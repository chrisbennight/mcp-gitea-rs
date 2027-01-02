//! Verify the gateway's caller assertion separately from the ingress bearer.

use std::{sync::Arc, time::Duration};

use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};
use gitea_mcp::ResourceOwner;
use jsonwebtoken::{
    Algorithm, AlgorithmFamily, DecodingKey, Validation, decode, decode_header, jwk::JwkSet,
};
use serde::Deserialize;
use tokio::{sync::Mutex, time::Instant};

const CACHE_TTL: Duration = Duration::from_mins(1);
/// A failed refresh is retried after this delay, with or without known keys.
const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(5);
/// Keys kept through failed refreshes stop verifying this long after their
/// last successful refresh. Five minutes rides out an issuer restart, while a
/// key removed from the published set still stops verifying within minutes
/// when the key service stays unreachable.
const MAX_KEY_AGE: Duration = Duration::from_mins(5);

#[derive(Clone)]
pub struct IdentityVerifier {
    issuer: String,
    actor: String,
    keys: KeySource,
}

/// One issuer's published verification keys, fetched on demand and cached.
#[derive(Clone)]
struct KeySource {
    jwks_url: url::Url,
    client: reqwest::Client,
    cache: Arc<Mutex<CachedKeys>>,
}

struct CachedKeys {
    /// The last successfully fetched key set and when it was fetched.
    keys: Option<(JwkSet, Instant)>,
    /// Why the last fetch failed, or that there was none.
    failure: String,
    /// The key service is not contacted again before this time.
    next_refresh: Instant,
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    original_issuer: Option<String>,
    act: Actor,
}

#[derive(Deserialize)]
struct Actor {
    sub: String,
}

/// Verifies an Authentik access token that a token-exchanging gateway sends
/// as the ingress bearer in place of the static bearer and `X-MCP-Identity`.
#[derive(Clone)]
pub struct AuthentikVerifier {
    issuer: String,
    audience: String,
    actor: String,
    keys: KeySource,
}

/// Marks a request whose caller was identified by an Authentik token, so the
/// gateway assertion check does not run for it.
#[derive(Clone, Copy)]
pub(crate) struct AuthentikAuthenticated;

#[derive(Deserialize)]
struct AuthentikClaims {
    sub: String,
    act: ExchangeActor,
}

#[derive(Deserialize)]
struct ExchangeActor {
    sub: String,
    /// The program the user signed in with, when the gateway names it. It is
    /// only logged, so an unexpected shape does not refuse the token.
    act: Option<serde_json::Value>,
}

impl IdentityVerifier {
    /// Build a verifier for the configured gateway's Ed25519 assertions.
    ///
    /// # Errors
    /// Returns the reason for invalid configuration or client setup.
    pub fn new(jwks_url: &str, issuer: String, actor: String) -> Result<Self, String> {
        if ResourceOwner::verified(&issuer, &actor).is_none() {
            return Err(invalid_setting("the issuer or the actor"));
        }
        Ok(Self {
            keys: KeySource::new(jwks_url)?,
            issuer,
            actor,
        })
    }

    async fn verify(&self, token: &str) -> Result<ResourceOwner, String> {
        let header = decode_header(token).map_err(|error| error.to_string())?;
        if header.alg != Algorithm::EdDSA {
            return Err(format!("the algorithm is {:?}, not EdDSA", header.alg));
        }
        let key = self.keys.key(header.kid).await?;
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&["gitea"]);
        validation.set_required_spec_claims(&["iss", "sub", "aud", "exp"]);
        validation.validate_nbf = true;
        validation.leeway = 30;
        let claims = decode::<Claims>(token, &key, &validation)
            .map_err(|error| error.to_string())?
            .claims;
        if claims.act.sub != self.actor {
            return Err(wrong_actor(&claims.act.sub, &self.actor));
        }
        ResourceOwner::verified(
            claims.original_issuer.as_deref().unwrap_or(&self.issuer),
            &claims.sub,
        )
        .ok_or_else(|| INVALID_OWNER.to_owned())
    }
}

impl AuthentikVerifier {
    /// Build a verifier for RS256 tokens from one Authentik provider.
    ///
    /// # Errors
    /// Returns the reason for invalid configuration or client setup.
    pub fn new(
        jwks_url: &str,
        issuer: String,
        audience: String,
        actor: String,
    ) -> Result<Self, String> {
        let bounded = |value: &str| {
            !value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
        };
        if ![&issuer, &audience, &actor]
            .iter()
            .all(|value| bounded(value))
        {
            return Err(invalid_setting("the issuer, the audience or the actor"));
        }
        Ok(Self {
            keys: KeySource::new(jwks_url)?,
            issuer,
            audience,
            actor,
        })
    }

    /// Return the caller named by a valid token, or why it is refused: it
    /// is not RS256 from a published RSA key with the configured issuer,
    /// audience, and outermost actor, or that has expired. Log the user and
    /// program of an accepted token.
    pub(crate) async fn verify(&self, token: &str) -> Result<ResourceOwner, String> {
        let header = decode_header(token).map_err(|error| error.to_string())?;
        if header.alg != Algorithm::RS256 {
            return Err(format!("the algorithm is {:?}, not RS256", header.alg));
        }
        let key = self.keys.key(header.kid).await?;
        if key.family() != AlgorithmFamily::Rsa {
            return Err("the published key is not an RSA key".to_owned());
        }
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[&self.audience]);
        validation.set_required_spec_claims(&["iss", "sub", "aud", "exp"]);
        validation.validate_nbf = true;
        validation.leeway = 30;
        let claims = decode::<AuthentikClaims>(token, &key, &validation)
            .map_err(|error| error.to_string())?
            .claims;
        // Only the outermost actor is compared. The next one names the program
        // and is only logged.
        if claims.act.sub != self.actor {
            return Err(wrong_actor(&claims.act.sub, &self.actor));
        }
        let owner = ResourceOwner::verified(&self.issuer, &claims.sub)
            .ok_or_else(|| INVALID_OWNER.to_owned())?;
        let program = claims.act.act.as_ref().and_then(|act| act["sub"].as_str());
        tracing::info!(
            target: "gitea_server::diagnostics",
            user = owner.subject(),
            program,
            "accepted a signed token"
        );
        Ok(owner)
    }
}

impl KeySource {
    fn new(jwks_url: &str) -> Result<Self, String> {
        let jwks_url = url::Url::parse(jwks_url).map_err(|error| format!("JWKS URL: {error}"))?;
        let private_http = match jwks_url.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback() || ip.is_private(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback() || ip.is_unique_local(),
            Some(url::Host::Domain(host)) => !host.contains('.'),
            None => false,
        };
        if !(jwks_url.scheme() == "https" || jwks_url.scheme() == "http" && private_http)
            || !jwks_url.username().is_empty()
            || jwks_url.password().is_some()
            || jwks_url.query().is_some()
            || jwks_url.fragment().is_some()
        {
            return Err("the JWKS URL must use HTTPS, or HTTP to a private address or a host name without a dot, and have no user name, password, query or fragment".to_owned());
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|error| format!("the JWKS client could not start: {error}"))?;
        Ok(Self {
            jwks_url,
            client,
            cache: Arc::new(Mutex::new(CachedKeys {
                keys: None,
                failure: "the signing keys have not been fetched yet".to_owned(),
                next_refresh: Instant::now(),
            })),
        })
    }

    async fn key(&self, id: Option<String>) -> Result<DecodingKey, String> {
        let id = id.ok_or("the token names no key (`kid`)")?;
        let keys = self.keys().await?;
        let key = keys
            .find(&id)
            .ok_or_else(|| format!("no published key has the ID {id:?}"))?;
        DecodingKey::from_jwk(key).map_err(|error| error.to_string())
    }

    async fn keys(&self) -> Result<JwkSet, String> {
        // Serialize refreshes and space out failed ones too. Unknown key IDs
        // and an unavailable key service cannot force unbounded requests to it.
        let mut cached = self.cache.lock().await;
        if Instant::now() >= cached.next_refresh {
            // Record the retry delay before fetching, so a caller that is
            // cancelled mid-fetch still spaces out the next attempt. Keep the
            // last good keys; MAX_KEY_AGE bounds how long they verify.
            cached.next_refresh = Instant::now() + RETRY_AFTER_FAILURE;
            match self.fetch_keys().await {
                Ok(keys) => {
                    let now = Instant::now();
                    cached.keys = Some((keys, now));
                    cached.next_refresh = now + CACHE_TTL;
                }
                Err(error) => {
                    cached.failure = format!("the signing keys could not be fetched: {error:#}");
                    tracing::warn!(target: "gitea_server::diagnostics", "{}", cached.failure);
                    cached.next_refresh = Instant::now() + RETRY_AFTER_FAILURE;
                }
            }
        }
        match &cached.keys {
            Some((keys, refreshed)) if refreshed.elapsed() < MAX_KEY_AGE => Ok(keys.clone()),
            Some(_) => Err(format!(
                "the signing keys are too old: the last successful fetch was more than {} seconds ago; {}",
                MAX_KEY_AGE.as_secs(),
                cached.failure
            )),
            None => Err(cached.failure.clone()),
        }
    }

    async fn fetch_keys(&self) -> anyhow::Result<JwkSet> {
        let response = self.client.get(self.jwks_url.clone()).send().await?;
        Ok(response.error_for_status()?.json().await?)
    }
}

fn invalid_setting(name: &str) -> String {
    format!("{name} is empty, longer than 512 bytes or has control characters")
}

const INVALID_OWNER: &str = "the issuer or `sub` is empty, too long or has control characters";

fn wrong_actor(actual: &str, expected: &str) -> String {
    format!("the actor (`act.sub`) is {actual:?}, not {expected:?}")
}

/// Refuse a request, with the reason in the log and in the reply.
pub(crate) fn unauthorized(reason: &str) -> Response {
    tracing::warn!(target: "gitea_server::diagnostics", reason, "refused a caller");
    (
        StatusCode::UNAUTHORIZED,
        axum::Json(serde_json::json!({"error": "unauthorized", "message": reason})),
    )
        .into_response()
}

pub(crate) async fn authenticate(
    State(verifier): State<Option<IdentityVerifier>>,
    mut request: Request,
    next: Next,
) -> Response {
    // The ingress layer already verified an Authentik token and recorded its
    // owner; such a request carries no gateway assertion.
    if request
        .extensions()
        .get::<AuthentikAuthenticated>()
        .is_some()
    {
        return next.run(request).await;
    }
    if let Some(verifier) = verifier {
        let mut headers = request.headers().get_all("x-mcp-identity").iter();
        // Without an assertion the request has no owner, so every such caller
        // counts as the one shared-bearer caller.
        let Some(token) = headers.next() else {
            return next.run(request).await;
        };
        let (Ok(token), None) = (token.to_str(), headers.next()) else {
            return unauthorized("`X-MCP-Identity` must be sent once, as text");
        };
        let owner = match verifier.verify(token).await {
            Ok(owner) => owner,
            Err(reason) => return unauthorized(&format!("`X-MCP-Identity`: {reason}")),
        };
        request.extensions_mut().insert(owner);
    }
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, routing::get};
    use jsonwebtoken::{EncodingKey, Header, encode};
    use serde_json::{Value, json};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio_util::sync::CancellationToken;

    const BEARER: &str = "synthetic-current-bearer-32-bytes-long";
    const PREVIOUS: &str = "synthetic-previous-bearer-32-bytes-long";

    fn token(subject: &str, changes: Value) -> String {
        // Public RFC 8032 test vector, used only by loopback fixtures.
        let der = "302e020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        let der: Vec<u8> = (0..der.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&der[i..i + 2], 16).unwrap())
            .collect();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut claims = json!({"iss":"https://gateway.test", "sub":subject, "aud":"gitea", "iat":now, "exp":now+120, "act":{"sub":"gateway.test"}, "original_issuer":"https://idp.test"});
        let Value::Object(changes) = changes else {
            panic!("fixture overrides must be an object");
        };
        claims.as_object_mut().unwrap().extend(changes);
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("fixture".into());
        encode(&header, &claims, &EncodingKey::from_ed_der(&der)).unwrap()
    }

    async fn serve(app: Router) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (origin, task)
    }

    /// Loopback key service that a test can make unavailable.
    #[derive(Default)]
    struct KeyService {
        unavailable: AtomicBool,
        slow: AtomicBool,
        requests: AtomicUsize,
    }

    impl KeyService {
        fn set_unavailable(&self, unavailable: bool) {
            self.unavailable.store(unavailable, Ordering::SeqCst);
        }

        fn requests(&self) -> usize {
            self.requests.load(Ordering::SeqCst)
        }
    }

    async fn jwks(State(service): State<Arc<KeyService>>) -> Response {
        service.requests.fetch_add(1, Ordering::SeqCst);
        if service.slow.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        if service.unavailable.load(Ordering::SeqCst) {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        Json(json!({"keys":[{"kty":"OKP", "crv":"Ed25519", "alg":"EdDSA", "use":"sig", "kid":"fixture", "x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]})).into_response()
    }

    async fn verifier() -> (IdentityVerifier, tokio::task::JoinHandle<()>) {
        verifier_for(Arc::default()).await
    }

    const AUTHENTIK_ISSUER: &str = "https://auth.test/application/o/tyk-upstream-gitea/";
    const AUTHENTIK_AUDIENCE: &str = "http://gitea-mcp:8000/mcp";
    /// Public modulus of the test-only key in `testdata/authentik-fixture-rsa.der`.
    const AUTHENTIK_MODULUS: &str = "0q71o24tqXDeBnmqRUlVPp0gpZUmMHE28bV5v4T2xUl5fIGObcM_1dbNjd1u3IGFr1J5HV6hCjXyfJueL6Z5PO19ohNlux3ImlW4cK5IWbA-9bwEIBVP84VhCK7FSKkaKECLdSB5-hqa3MMfH96cvHedeoEIkLZb8Wgo59BYuCFP1UekgUKC4qhUSYF-YxG5BqIzlnZZUIq4iyzPNLbYh_FbAOBwnQOIib63HGNY8MwPyjCQdR0zKTNRmEmx8_lLUCjrO8y1Zt5W-9VxkGDeXLZmmRjGcYPTPxrVZwwAfk2kakk5QXw6dmzfsE0LNLoONUrkXxeb81KyEHnisciO7Q";

    /// Authentik-style key set: the RSA signing key, plus an Ed25519 key that
    /// must not verify RS256 tokens even when a token names it.
    async fn authentik_jwks() -> Json<Value> {
        Json(json!({"keys":[
            {"kty":"RSA", "alg":"RS256", "use":"sig", "kid":"authentik", "n":AUTHENTIK_MODULUS, "e":"AQAB"},
            {"kty":"OKP", "crv":"Ed25519", "alg":"EdDSA", "use":"sig", "kid":"fixture", "x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
        ]}))
    }

    /// An Authentik token as Tyk receives it from token exchange. A `null`
    /// override removes the claim.
    fn authentik_token(subject: &str, changes: Value) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut claims = json!({"iss":AUTHENTIK_ISSUER, "sub":subject, "aud":AUTHENTIK_AUDIENCE, "iat":now, "exp":now+240, "act":{"sub":"tyk-exchange"}, "scope":"tyk"});
        let Value::Object(changes) = changes else {
            panic!("fixture overrides must be an object");
        };
        for (name, value) in changes {
            if value.is_null() {
                claims.as_object_mut().unwrap().remove(&name);
            } else {
                claims[name] = value;
            }
        }
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("authentik".into());
        header.typ = Some("JWT".into());
        let key =
            EncodingKey::from_rsa_der(include_bytes!("../testdata/authentik-fixture-rsa.der"));
        encode(&header, &claims, &key).unwrap()
    }

    fn authentik_verifier(origin: &str) -> AuthentikVerifier {
        AuthentikVerifier::new(
            &format!("{origin}/authentik/jwks"),
            AUTHENTIK_ISSUER.into(),
            AUTHENTIK_AUDIENCE.into(),
            "tyk-exchange".into(),
        )
        .unwrap()
    }

    async fn key_origin(service: Arc<KeyService>) -> (String, tokio::task::JoinHandle<()>) {
        serve(
            Router::new()
                .route("/jwks", get(jwks))
                .route("/authentik/jwks", get(authentik_jwks))
                .with_state(service),
        )
        .await
    }

    async fn verifier_for(
        service: Arc<KeyService>,
    ) -> (IdentityVerifier, tokio::task::JoinHandle<()>) {
        let (origin, task) = key_origin(service).await;
        (
            IdentityVerifier::new(
                &format!("{origin}/jwks"),
                "https://gateway.test".into(),
                "gateway.test".into(),
            )
            .unwrap(),
            task,
        )
    }

    #[tokio::test]
    async fn verifies_signature_issuer_audience_actor_and_time() {
        let (verifier, task) = verifier().await;
        assert_eq!(
            verifier.verify(&token("alice", json!({}))).await.ok(),
            ResourceOwner::verified("https://idp.test", "alice")
        );
        assert_eq!(
            verifier
                .verify(&token("alice", json!({"original_issuer":null})))
                .await
                .ok(),
            ResourceOwner::verified("https://gateway.test", "alice")
        );
        for changes in [
            json!({"iss":"https://other.test"}),
            json!({"aud":"other"}),
            json!({"act":{"sub":"other"}}),
            json!({"exp":1}),
            json!({"nbf":u32::MAX}),
            json!({"sub":""}),
            json!({"original_issuer":""}),
        ] {
            assert!(verifier.verify(&token("alice", changes)).await.is_err());
        }
        let signed = token("alice", json!({}));
        let mut tampered = signed.into_bytes();
        let index = tampered.iter().rposition(|byte| *byte == b'.').unwrap() + 1;
        tampered[index] = if tampered[index] == b'A' { b'B' } else { b'A' };
        assert!(
            verifier
                .verify(std::str::from_utf8(&tampered).unwrap())
                .await
                .is_err()
        );
        assert!(verifier.verify("invalid").await.is_err());
        task.abort();
    }

    #[tokio::test]
    async fn authentik_tokens_need_rs256_issuer_audience_expiry_and_exchange_actor() {
        let (origin, task) = key_origin(Arc::default()).await;
        let verifier = authentik_verifier(&origin);
        let alice = ResourceOwner::verified(AUTHENTIK_ISSUER, "alice");
        for accepted in [
            json!({}),
            json!({"aud":["other", AUTHENTIK_AUDIENCE]}),
            json!({"nbf":0}),
            // Only the outermost actor counts.
            json!({"act":{"sub":"tyk-exchange", "act":{"sub":"earlier"}}}),
        ] {
            assert_eq!(
                verifier
                    .verify(&authentik_token("alice", accepted.clone()))
                    .await
                    .ok(),
                alice,
                "{accepted}"
            );
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        for refused in [
            json!({"iss":"https://auth.test/application/o/other/"}),
            json!({"iss":AUTHENTIK_ISSUER.trim_end_matches('/')}),
            json!({"iss":null}),
            json!({"aud":"http://other-mcp:8000/mcp"}),
            json!({"aud":null}),
            json!({"exp":now - 60}),
            json!({"exp":null}),
            json!({"nbf":now + 600}),
            json!({"act":null}),
            json!({"act":{"sub":"tyk"}}),
            json!({"act":{"sub":"earlier", "act":{"sub":"tyk-exchange"}}}),
            json!({"sub":""}),
            json!({"sub":null}),
        ] {
            assert!(
                verifier
                    .verify(&authentik_token("alice", refused.clone()))
                    .await
                    .is_err(),
                "{refused}"
            );
        }
        let reason = verifier
            .verify(&authentik_token("alice", json!({"aud":"other"})))
            .await
            .unwrap_err();
        assert_eq!(reason, "InvalidAudience");
        // A gateway assertion is EdDSA; an HMAC token could be forged from a
        // published key; and an RS256 header naming a non-RSA key is refused.
        let claims = json!({"iss":AUTHENTIK_ISSUER, "sub":"alice", "aud":AUTHENTIK_AUDIENCE, "exp":now+240, "act":{"sub":"tyk-exchange"}});
        let mut hmac = Header::new(Algorithm::HS256);
        hmac.kid = Some("authentik".into());
        let rsa =
            EncodingKey::from_rsa_der(include_bytes!("../testdata/authentik-fixture-rsa.der"));
        let mut wrong_key = Header::new(Algorithm::RS256);
        wrong_key.kid = Some("fixture".into());
        for token in [
            token(
                "alice",
                json!({"iss":AUTHENTIK_ISSUER, "aud":AUTHENTIK_AUDIENCE, "act":{"sub":"tyk-exchange"}}),
            ),
            encode(
                &hmac,
                &claims,
                &EncodingKey::from_secret(AUTHENTIK_MODULUS.as_bytes()),
            )
            .unwrap(),
            encode(&wrong_key, &claims, &rsa).unwrap(),
        ] {
            assert!(verifier.verify(&token).await.is_err());
        }
        let mut tampered = authentik_token("alice", json!({})).into_bytes();
        let index = tampered.iter().rposition(|byte| *byte == b'.').unwrap() + 1;
        tampered[index] = if tampered[index] == b'A' { b'B' } else { b'A' };
        assert!(
            verifier
                .verify(std::str::from_utf8(&tampered).unwrap())
                .await
                .is_err()
        );
        task.abort();
    }

    /// Move the verifier's clock forward. The clock keeps running during
    /// loopback requests, because a paused clock auto-advances to the client's
    /// request timeout while the runtime waits for I/O.
    async fn elapse(duration: Duration) {
        tokio::time::pause();
        tokio::time::advance(duration).await;
        tokio::time::resume();
    }

    #[tokio::test]
    async fn known_keys_verify_when_a_refresh_fails_after_the_cache_period() {
        let service = Arc::new(KeyService::default());
        let (verifier, task) = verifier_for(service.clone()).await;
        let signed = token("alice", json!({}));
        assert!(verifier.verify(&signed).await.is_ok());
        service.set_unavailable(true);
        elapse(CACHE_TTL).await;
        assert_eq!(
            verifier.verify(&signed).await.ok(),
            ResourceOwner::verified("https://idp.test", "alice")
        );
        assert_eq!(service.requests(), 2);
        task.abort();
    }

    #[tokio::test]
    async fn failed_first_fetch_is_retried_after_the_short_interval() {
        let service = Arc::new(KeyService::default());
        service.set_unavailable(true);
        let (verifier, task) = verifier_for(service.clone()).await;
        let signed = token("alice", json!({}));
        assert!(verifier.verify(&signed).await.is_err());
        service.set_unavailable(false);
        assert!(verifier.verify(&signed).await.is_err());
        assert_eq!(service.requests(), 1);
        elapse(RETRY_AFTER_FAILURE).await;
        assert!(verifier.verify(&signed).await.is_ok());
        assert_eq!(service.requests(), 2);
        task.abort();
    }

    #[tokio::test]
    async fn retained_keys_stop_verifying_after_the_maximum_age() {
        let service = Arc::new(KeyService::default());
        let (verifier, task) = verifier_for(service.clone()).await;
        let signed = token("alice", json!({}));
        assert!(verifier.verify(&signed).await.is_ok());
        service.set_unavailable(true);
        elapse(MAX_KEY_AGE.saturating_sub(Duration::from_secs(1))).await;
        assert!(verifier.verify(&signed).await.is_ok());
        elapse(RETRY_AFTER_FAILURE).await;
        let reason = verifier.verify(&signed).await.unwrap_err();
        assert!(reason.contains("too old"), "{reason}");
        assert!(reason.contains("could not be fetched"), "{reason}");
        assert_eq!(service.requests(), 3);
        task.abort();
    }

    #[tokio::test]
    async fn a_slow_failed_fetch_delays_the_next_one_from_its_end() {
        let service = Arc::new(KeyService::default());
        service.slow.store(true, Ordering::SeqCst);
        service.set_unavailable(true);
        let (verifier, task) = verifier_for(service.clone()).await;
        let signed = token("alice", json!({}));
        assert!(verifier.verify(&signed).await.is_err());
        assert_eq!(service.requests(), 1);
        service.slow.store(false, Ordering::SeqCst);
        elapse(RETRY_AFTER_FAILURE.saturating_sub(Duration::from_secs(1))).await;
        assert!(verifier.verify(&signed).await.is_err());
        assert_eq!(service.requests(), 1);
        task.abort();
    }

    #[tokio::test]
    async fn a_cancelled_fetch_still_delays_the_next_one() {
        let service = Arc::new(KeyService::default());
        service.slow.store(true, Ordering::SeqCst);
        let (verifier, task) = verifier_for(service.clone()).await;
        let signed = token("alice", json!({}));
        assert!(
            tokio::time::timeout(Duration::from_millis(200), verifier.verify(&signed))
                .await
                .is_err()
        );
        assert_eq!(service.requests(), 1);
        service.slow.store(false, Ordering::SeqCst);
        assert!(verifier.verify(&signed).await.is_err());
        assert_eq!(service.requests(), 1);
        elapse(RETRY_AFTER_FAILURE).await;
        assert!(verifier.verify(&signed).await.is_ok());
        assert_eq!(service.requests(), 2);
        task.abort();
    }

    #[tokio::test]
    async fn refreshes_stay_rate_limited_while_the_key_service_fails() {
        for known in [false, true] {
            let service = Arc::new(KeyService::default());
            let (verifier, task) = verifier_for(service.clone()).await;
            let signed = token("alice", json!({}));
            if known {
                assert!(verifier.verify(&signed).await.is_ok());
                elapse(CACHE_TTL).await;
            }
            service.set_unavailable(true);
            let before = service.requests();
            for (step, attempts) in [
                (Duration::ZERO, 1),
                (
                    RETRY_AFTER_FAILURE.saturating_sub(Duration::from_secs(1)),
                    1,
                ),
                (Duration::from_secs(1), 2),
            ] {
                elapse(step).await;
                // Concurrent callers share one serialized refresh.
                let owners =
                    futures_util::future::join_all((0..8).map(|_| verifier.verify(&signed))).await;
                assert!(owners.iter().all(|owner| owner.is_ok() == known));
                assert_eq!(service.requests() - before, attempts, "known keys: {known}");
            }
            task.abort();
        }
    }

    struct Rpc {
        client: reqwest::Client,
        endpoint: String,
    }

    impl Rpc {
        async fn call(
            &self,
            identity: &str,
            bearer: &str,
            session: Option<&str>,
            method: &str,
            params: Value,
        ) -> (reqwest::header::HeaderMap, Value) {
            let mut request = self
                .client
                .post(&self.endpoint)
                .bearer_auth(bearer)
                .header("x-mcp-identity", identity)
                .header("accept", "application/json, text/event-stream")
                .header("mcp-protocol-version", "2025-11-25")
                .json(&json!({"jsonrpc":"2.0", "id":1, "method":method, "params":params}));
            if let Some(session) = session {
                request = request.header("mcp-session-id", session);
            }
            let response = request.send().await.unwrap();
            assert!(response.status().is_success());
            let headers = response.headers().clone();
            let text = response.text().await.unwrap();
            let value = serde_json::from_str(&text).unwrap_or_else(|_| {
                text.lines()
                    .filter_map(|line| line.strip_prefix("data:"))
                    .find_map(|line| serde_json::from_str(line).ok())
                    .unwrap()
            });
            (headers, value)
        }

        /// A protocol 2026-07-28 request: no session, the protocol metadata in
        /// `_meta`, and the standard routing headers.
        async fn call_sessionless(
            &self,
            identity: &str,
            method: &str,
            params: Value,
        ) -> (StatusCode, reqwest::header::HeaderMap, Value) {
            self.call_sessionless_as(BEARER, Some(identity), method, params)
                .await
        }

        /// A sessionless request with any bearer and an optional gateway
        /// assertion. A refused request yields a null body.
        async fn call_sessionless_as(
            &self,
            bearer: &str,
            identity: Option<&str>,
            method: &str,
            mut params: Value,
        ) -> (StatusCode, reqwest::header::HeaderMap, Value) {
            params["_meta"] = json!({
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
            });
            let mut request = self
                .client
                .post(&self.endpoint)
                .bearer_auth(bearer)
                .header("accept", "application/json, text/event-stream")
                .header("mcp-protocol-version", "2026-07-28")
                .header("mcp-method", method);
            if let Some(identity) = identity {
                request = request.header("x-mcp-identity", identity);
            }
            if let Some(name) = params
                .get("name")
                .or_else(|| params.get("uri"))
                .and_then(Value::as_str)
                .filter(|_| matches!(method, "tools/call" | "resources/read"))
            {
                request = request.header("mcp-name", name);
            }
            let response = request
                .json(&json!({"jsonrpc":"2.0", "id":1, "method":method, "params":params}))
                .send()
                .await
                .unwrap();
            let status = response.status();
            let headers = response.headers().clone();
            let text = response.text().await.unwrap();
            if status == StatusCode::UNAUTHORIZED {
                return (status, headers, Value::Null);
            }
            let value = serde_json::from_str(&text).unwrap_or_else(|_| {
                text.lines()
                    .filter_map(|line| line.strip_prefix("data:"))
                    .find_map(|line| serde_json::from_str(line).ok())
                    .unwrap()
            });
            (status, headers, value)
        }

        async fn initialize(&self, identity: &str, bearer: &str) -> String {
            let (headers, _) = self.call(identity, bearer, None, "initialize", json!({"protocolVersion":"2025-11-25", "capabilities":{}, "clientInfo":{"name":"fixture", "version":"1"}})).await;
            let session = headers["mcp-session-id"].to_str().unwrap().to_string();
            let response = self
                .client
                .post(&self.endpoint)
                .bearer_auth(bearer)
                .header("x-mcp-identity", identity)
                .header("mcp-session-id", &session)
                .header("accept", "application/json, text/event-stream")
                .header("mcp-protocol-version", "2025-11-25")
                .json(&json!({"jsonrpc":"2.0", "method":"notifications/initialized"}))
                .send()
                .await
                .unwrap();
            assert!(response.status().is_success());
            session
        }
    }

    struct Fixture {
        rpc: Rpc,
        cancel: CancellationToken,
        tasks: [tokio::task::JoinHandle<()>; 3],
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.cancel.cancel();
            for task in &self.tasks {
                task.abort();
            }
        }
    }

    async fn fixture() -> Fixture {
        let (origin, keys_task) = key_origin(Arc::default()).await;
        let identity = IdentityVerifier::new(
            &format!("{origin}/jwks"),
            "https://gateway.test".into(),
            "gateway.test".into(),
        )
        .unwrap();
        let authentik = authentik_verifier(&origin);
        let (upstream, upstream_task) = serve(
            Router::new()
                .route(
                    "/api/v1/repos/fixture/fixture/actions/jobs/1/logs",
                    get(|| async { "fixture log line\n".repeat(8192) }),
                )
                .route(
                    "/api/v1/repos/fixture/fixture/actions/secrets/FIXTURE",
                    axum::routing::put(|body: String| async move {
                        if body.contains("made-up value") {
                            StatusCode::NO_CONTENT
                        } else {
                            StatusCode::BAD_REQUEST
                        }
                    }),
                ),
        )
        .await;
        let settings = crate::config::Settings {
            upstream_url: upstream.clone(),
            service_token: "fixture".into(),
            token_credentials: None,
            gateway_bearer_current: BEARER.into(),
            gateway_bearer_previous: Some(PREVIOUS.into()),
            host: "127.0.0.1".into(),
            port: 0,
            allowed_hosts: vec!["127.0.0.1".into()],
            allowed_origins: vec![],
            timeout: Duration::from_secs(5),
            body_timeout: Duration::from_secs(5),
            max_request_bytes: 1024 * 1024,
            max_concurrent_requests: 8,
            max_response_bytes: gitea_api::DEFAULT_MAX_RESPONSE_BYTES,
            max_stored_bytes: gitea_mcp::DEFAULT_MAX_STORED_BYTES,
            max_reply_bytes: 64 * 1024,
            file_public_origin: Some("http://127.0.0.1".into()),
            file_client_origin: Some("https://files.test".into()),
            package_uploads: crate::config::PackageUploadSettings::default(),
            identity: Some(identity),
            authentik: Some(authentik),
            approval: None,
            log_level: "info".into(),
        };
        let client = Arc::new(
            gitea_api::GiteaClient::new(&upstream, "fixture", Duration::from_secs(5)).unwrap(),
        );
        let files =
            gitea_mcp::files::FilePlane::new("http://files", Duration::from_secs(30)).unwrap();
        let cancel = CancellationToken::new();
        let (origin, server_task) = serve(
            crate::server::router(&settings, client, None, Some(files), &cancel).expect("router"),
        )
        .await;
        let rpc = Rpc {
            client: reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap(),
            endpoint: format!("{origin}/mcp"),
        };
        Fixture {
            rpc,
            cancel,
            tasks: [server_task, upstream_task, keys_task],
        }
    }

    #[tokio::test]
    async fn retained_reads_selection_listing_and_downloads_follow_identity_across_sessions() {
        let fixture = fixture().await;
        let rpc = &fixture.rpc;
        for bad in [&["unverified"][..], &["é"], &["", ""]] {
            let mut request = rpc.client.post(&rpc.endpoint).bearer_auth(BEARER);
            for value in bad {
                request = request.header("x-mcp-identity", *value);
            }
            assert_eq!(
                request.send().await.unwrap().status(),
                StatusCode::UNAUTHORIZED
            );
        }
        let alice = token("alice", json!({}));
        let first = rpc.initialize(&alice, BEARER).await;
        let (_, result) = rpc.call(&alice, BEARER, Some(&first), "tools/call", json!({"name":"api_read", "arguments":{"operation_id":"downloadActionsRunJobLogs", "arguments":{"owner":"fixture", "repo":"fixture", "job_id":1}}})).await;
        let uri = result["result"]["structuredContent"]["payload"]["resource_uri"]
            .as_str()
            .unwrap();
        assert!(
            rpc.client
                .delete(&rpc.endpoint)
                .bearer_auth(BEARER)
                .header("x-mcp-identity", &alice)
                .header("mcp-session-id", &first)
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );
        let reissued = token(
            "alice",
            json!({"exp":SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()+180}),
        );
        let second = rpc.initialize(&reissued, PREVIOUS).await;
        for (identity, owns) in [
            (&reissued, true),
            (&token("bob", json!({})), false),
            (
                &token("alice", json!({"original_issuer":"https://other-idp.test"})),
                false,
            ),
        ] {
            // The current request identity wins even when a caller presents an
            // existing transport session identifier belonging to another user.
            for (method, params) in [
                ("resources/read", json!({"uri":uri})),
                (
                    "tools/call",
                    json!({"name":"result_select", "arguments":{"uri":uri, "mode":"search", "text":"fixture"}}),
                ),
                ("files/authorizeDownload", json!({"uri":uri})),
            ] {
                let (_, reply) = rpc
                    .call(identity, PREVIOUS, Some(&second), method, params)
                    .await;
                // A tool call reports another owner's result as missing with a
                // tool result marked as an error; other methods with a
                // protocol error.
                let refused = reply.get("error").is_some() || reply["result"]["isError"] == true;
                assert_eq!(refused, !owns, "{method}: {reply}");
                if !owns {
                    if method == "tools/call" {
                        assert_eq!(reply["result"]["isError"], true, "{reply}");
                    } else {
                        assert!(reply.get("error").is_some(), "{method}: {reply}");
                    }
                }
            }
            let (_, listed) = rpc
                .call(
                    identity,
                    PREVIOUS,
                    Some(&second),
                    "resources/list",
                    json!({}),
                )
                .await;
            assert_eq!(listed.to_string().contains(uri), owns);
        }
    }

    #[tokio::test]
    async fn prepared_links_transfer_a_result_and_a_secret() {
        let fixture = fixture().await;
        let rpc = &fixture.rpc;
        let (alice, bob) = (token("alice", json!({})), token("bob", json!({})));
        let call = async |identity: &str, name: &str, arguments: Value| {
            let params = json!({"name":name, "arguments":arguments});
            rpc.call_sessionless(identity, "tools/call", params).await.2["result"].clone()
        };
        let send = async |link: &Value, body: &'static str| {
            let url = link["url"].as_str().unwrap();
            let path = url.strip_prefix("https://files.test").unwrap();
            let method = link["method"].as_str().unwrap().parse().unwrap();
            let url = rpc.endpoint.replace("/mcp", path);
            let mut request = rpc.client.request(method, url).body(body);
            for (name, value) in link["headers"].as_object().unwrap() {
                request = request.header(name, value.as_str().unwrap());
            }
            request.send().await.unwrap()
        };

        let result = call(&alice, "api_read", json!({"operation_id":"downloadActionsRunJobLogs", "arguments":{"owner":"fixture", "repo":"fixture", "job_id":1}})).await;
        let payload = &result["structuredContent"]["payload"];
        assert!(
            payload["reason"]
                .as_str()
                .unwrap()
                .contains("prepare_download")
        );
        let uri = json!({"uri":payload["resource_uri"]});
        assert_eq!(
            call(&bob, "prepare_download", uri.clone()).await["isError"],
            true
        );
        let prepared = call(&alice, "prepare_download", uri).await;
        let download = send(&prepared["structuredContent"]["download"], "").await;
        let complete = download.text().await.unwrap();
        assert_eq!(complete, "fixture log line\n".repeat(8192));

        let prepared = call(&alice, "prepare_upload", json!({})).await["structuredContent"].clone();
        let uploaded = send(&prepared["upload"], "made-up value").await;
        assert_eq!(uploaded.status(), StatusCode::NO_CONTENT);
        let secret = json!({"owner":"fixture", "repo":"fixture", "name":"FIXTURE", "data_file":prepared["data_file"]});
        let set = call(&alice, "repository_secret_set", secret).await;
        assert_eq!(set["isError"], false, "{set}");
        assert!(!set.to_string().contains("made-up value"));
    }

    #[tokio::test]
    async fn sessionless_requests_keep_retained_results_with_the_identity() {
        let fixture = fixture().await;
        let rpc = &fixture.rpc;
        let alice = token("alice", json!({}));
        let (status, headers, result) = rpc.call_sessionless(&alice, "tools/call", json!({"name":"api_read", "arguments":{"operation_id":"downloadActionsRunJobLogs", "arguments":{"owner":"fixture", "repo":"fixture", "job_id":1}}})).await;
        assert_eq!(status, StatusCode::OK, "{result}");
        assert!(!headers.contains_key("mcp-session-id"));
        let uri = result["result"]["structuredContent"]["payload"]["resource_uri"]
            .as_str()
            .unwrap()
            .to_owned();
        let bob = token("bob", json!({}));
        for (identity, owns) in [(&alice, true), (&bob, false)] {
            let (read_status, _, read) = rpc
                .call_sessionless(identity, "resources/read", json!({"uri":uri}))
                .await;
            // Owned or not, the reply is an ordinary JSON-RPC response.
            assert_eq!(read_status, StatusCode::OK, "{read}");
            let (_, _, selected) = rpc.call_sessionless(identity, "tools/call", json!({"name":"result_select", "arguments":{"uri":uri, "mode":"search", "text":"fixture"}})).await;
            let (_, _, download) = rpc
                .call_sessionless(identity, "files/authorizeDownload", json!({"uri":uri}))
                .await;
            if owns {
                assert!(read["result"]["contents"].is_array(), "{read}");
                // A caller's own result must never be cached for others.
                assert_eq!(read["result"]["cacheScope"], "private", "{read}");
                assert_eq!(selected["result"]["isError"], false, "{selected}");
                assert!(download["result"]["download"].is_object(), "{download}");
            } else {
                // Protocol 2026-07-28 reports a missing resource as invalid
                // params rather than the older resource-not-found code.
                assert_eq!(read["error"]["code"], -32602, "{read}");
                assert_eq!(selected["result"]["isError"], true, "{selected}");
                assert!(download.get("error").is_some(), "{download}");
            }
        }
        let (status, _, upload) = rpc
            .call_sessionless(&alice, "files/authorizeUpload", json!({}))
            .await;
        assert_eq!(status, StatusCode::OK, "{upload}");
        assert!(
            upload["result"]["upload"]["headers"].is_object(),
            "{upload}"
        );
        // The same result is visible to the same identity in a session, where
        // a missing resource keeps the older code.
        let session = rpc.initialize(&alice, BEARER).await;
        let (_, read) = rpc
            .call(
                &alice,
                BEARER,
                Some(&session),
                "resources/read",
                json!({"uri":uri}),
            )
            .await;
        assert!(read["result"]["contents"].is_array(), "{read}");
        let session = rpc.initialize(&bob, BEARER).await;
        let (_, read) = rpc
            .call(
                &bob,
                BEARER,
                Some(&session),
                "resources/read",
                json!({"uri":uri}),
            )
            .await;
        assert_eq!(read["error"]["code"], -32002, "{read}");
    }
    #[tokio::test]
    async fn authentik_bearer_stands_in_for_the_static_bearer_and_gateway_assertion() {
        let fixture = fixture().await;
        let rpc = &fixture.rpc;
        let authentik = authentik_token("alice", json!({}));
        let waygate = token("alice", json!({}));
        let produce = json!({"name":"api_read", "arguments":{"operation_id":"downloadActionsRunJobLogs", "arguments":{"owner":"fixture", "repo":"fixture", "job_id":1}}});
        let (status, _, result) = rpc
            .call_sessionless_as(&authentik, None, "tools/call", produce.clone())
            .await;
        assert_eq!(status, StatusCode::OK, "{result}");
        let uri = result["result"]["structuredContent"]["payload"]["resource_uri"]
            .as_str()
            .unwrap()
            .to_owned();
        // The result belongs to the Authentik issuer and subject, so the same
        // subject through the gateway assertion does not own it.
        let read = json!({"uri":uri});
        let (_, _, own) = rpc
            .call_sessionless_as(&authentik, None, "resources/read", read.clone())
            .await;
        assert!(own["result"]["contents"].is_array(), "{own}");
        let (_, _, other) = rpc
            .call_sessionless(&waygate, "resources/read", read.clone())
            .await;
        assert_eq!(other["error"]["code"], -32602, "{other}");
        // The bearer with an assertion still works.
        let (status, _, unchanged) = rpc
            .call_sessionless(&waygate, "tools/call", produce.clone())
            .await;
        assert_eq!(status, StatusCode::OK, "{unchanged}");
        for (bearer, identity) in [
            // Two identities for one request are refused.
            (authentik.as_str(), Some(waygate.as_str())),
            (BEARER, Some("unverified")),
            (waygate.as_str(), None),
            ("not-a-token", None),
        ] {
            let (status, _, _) = rpc
                .call_sessionless_as(bearer, identity, "tools/call", produce.clone())
                .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        let expired = authentik_token("alice", json!({"exp":1}));
        let (status, _, _) = rpc
            .call_sessionless_as(&expired, None, "resources/read", read)
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn the_bearer_alone_is_one_shared_caller_apart_from_verified_ones() {
        let fixture = fixture().await;
        let rpc = &fixture.rpc;
        let alice = token("alice", json!({}));
        let produce = json!({"name":"api_read", "arguments":{"operation_id":"downloadActionsRunJobLogs", "arguments":{"owner":"fixture", "repo":"fixture", "job_id":1}}});
        let (status, _, result) = rpc
            .call_sessionless_as(BEARER, None, "tools/call", produce.clone())
            .await;
        assert_eq!(status, StatusCode::OK, "{result}");
        let shared =
            json!({"uri":result["result"]["structuredContent"]["payload"]["resource_uri"]});
        let (_, _, result) = rpc.call_sessionless(&alice, "tools/call", produce).await;
        let owned = json!({"uri":result["result"]["structuredContent"]["payload"]["resource_uri"]});
        for (bearer, identity, uri, visible) in [
            (BEARER, None, &shared, true),
            (PREVIOUS, None, &shared, true),
            (BEARER, None, &owned, false),
            (BEARER, Some(alice.as_str()), &shared, false),
        ] {
            let (_, _, read) = rpc
                .call_sessionless_as(bearer, identity, "resources/read", uri.clone())
                .await;
            assert_eq!(read["result"]["contents"].is_array(), visible, "{read}");
        }
    }
}
