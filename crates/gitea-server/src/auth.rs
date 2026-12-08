use axum::{
    body::Body,
    http::{Request, StatusCode, header::AUTHORIZATION},
    response::{IntoResponse, Response},
};
use subtle::ConstantTimeEq;
use tower::{Layer, Service};

use crate::identity::{AuthentikAuthenticated, AuthentikVerifier};

#[derive(Clone)]
pub struct BearerLayer {
    current: Vec<u8>,
    previous: Option<Vec<u8>>,
    authentik: Option<AuthentikVerifier>,
}

impl BearerLayer {
    pub fn new(
        current: String,
        previous: Option<String>,
        authentik: Option<AuthentikVerifier>,
    ) -> Self {
        Self {
            current: current.into_bytes(),
            previous: previous.map(String::into_bytes),
            authentik,
        }
    }
}

impl<S> Layer<S> for BearerLayer {
    type Service = BearerService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        BearerService {
            inner,
            current: self.current.clone(),
            previous: self.previous.clone(),
            authentik: self.authentik.clone(),
        }
    }
}

#[derive(Clone)]
pub struct BearerService<S> {
    inner: S,
    current: Vec<u8>,
    previous: Option<Vec<u8>>,
    authentik: Option<AuthentikVerifier>,
}

type Pending<E> = futures_util::future::BoxFuture<'static, Result<Response, E>>;

impl<S> Service<Request<Body>> for BearerService<S>
where
    S: Service<Request<Body>, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = futures_util::future::Either<
        S::Future,
        futures_util::future::Either<
            std::future::Ready<Result<Response, S::Error>>,
            Pending<S::Error>,
        >,
    >;

    fn poll_ready(
        &mut self,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(context)
    }

    fn call(&mut self, mut request: Request<Body>) -> Self::Future {
        use futures_util::future::Either;
        let candidate = request
            .headers()
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        let valid = candidate.is_some_and(|candidate| {
            matches_secret(candidate.as_bytes(), &self.current)
                || self
                    .previous
                    .as_deref()
                    .is_some_and(|previous| matches_secret(candidate.as_bytes(), previous))
        });
        if valid {
            return Either::Left(self.inner.call(request));
        }
        let unauthorized = || {
            Either::Right(Either::Left(std::future::ready(Ok(
                StatusCode::UNAUTHORIZED.into_response(),
            ))))
        };
        // A bearer that is not a static secret may be an Authentik token. It
        // replaces the gateway assertion, so a request carrying both is refused.
        let (Some(authentik), Some(token)) = (self.authentik.clone(), candidate) else {
            return unauthorized();
        };
        if request.headers().contains_key("x-mcp-identity") {
            return unauthorized();
        }
        let token = token.to_owned();
        // The ready service is used for this request; a fresh clone stays here.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        Either::Right(Either::Right(Box::pin(async move {
            let Some(owner) = authentik.verify(&token).await else {
                return Ok(StatusCode::UNAUTHORIZED.into_response());
            };
            request.extensions_mut().insert(owner);
            request.extensions_mut().insert(AuthentikAuthenticated);
            inner.call(request).await
        })))
    }
}

fn matches_secret(candidate: &[u8], expected: &[u8]) -> bool {
    candidate.len() == expected.len() && candidate.ct_eq(expected).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_exact_secret() {
        assert!(matches_secret(b"correct", b"correct"));
        assert!(!matches_secret(b"incorrect", b"correct"));
        assert!(!matches_secret(b"correct-extra", b"correct"));
    }
}
