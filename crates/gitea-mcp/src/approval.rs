//! Human approval, either once or for a period, for the few Gitea calls that can
//! cause severe, hard-to-undo damage.
//!
//! A gated call made without a valid approval token creates a pending request and
//! returns the approval page address along with an opaque token for the calling
//! host to keep. A named person decides on the page, which `gitea-server` serves
//! behind the operator's sign-in proxy. The client then calls again with the token.
//!
//! "Approve once" is bound to the tool, its arguments (object key order does not
//! matter), and the caller identity verified by the transport. One admitted attempt
//! consumes the approval, even if that attempt fails or its outcome is unknown.
//! Approval for a period is bound only to the caller and covers every gated call
//! until the period ends or a person revokes it. The page displays every value
//! exactly, or no request is created.
//!
//! This follows the approval contract of authentik-mcp-rs so that agents see
//! one convention across servers. State lives in memory in one process with
//! bounded capacity; a restart drops every pending and approved request.
//!
//! Which calls are gated, and how the lanes and the token tool ask, is in the
//! `gate` module.

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rmcp::model::{CallToolResult, ContentBlock, MetaObject};
use serde::Serialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

pub(crate) mod gate;

/// Live and recently finished requests kept at once, across every client.
const MAX_SESSIONS: usize = 256;
/// Summary lines shown to the approver for one request.
pub const MAX_SUMMARY_LINES: usize = 64;
const MAX_SUMMARY_LABEL_BYTES: usize = 64;
/// Longest value on one line, measured before escaping.
pub const MAX_SUMMARY_VALUE_BYTES: usize = 2048;
/// Labels and values of one request together, as shown.
const MAX_SUMMARY_BYTES: usize = 128 * 1024;
/// Labels and values of every held request together, as shown. This bounds the
/// memory held and the size of one approval page response.
const MAX_HELD_SUMMARY_BYTES: usize = 4 * 1024 * 1024;
const TOKEN_BYTES: usize = 32;
/// Length of an encoded approval token. Tool schemas use it as the bound.
pub const ENCODED_TOKEN_LEN: usize = 43;
/// Longest period a person can approve.
pub const MAX_PERIOD: Duration = Duration::from_hours(24);

/// Time limits for deciding a request and for using an approval.
#[derive(Clone, Copy, Debug)]
pub struct ApprovalLimits {
    pub pending_ttl: Duration,
    pub once_ttl: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ApprovalState {
    Pending,
    Approved,
    Denied,
    Consumed,
    Expired,
    Revoked,
}

/// What the approver allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ApprovalMode {
    Once,
    Timed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalError {
    UnknownSession,
    Capacity,
    Pending,
    Denied,
    Expired,
    Consumed,
    Revoked,
    RequestMismatch,
    AlreadyDecided,
    NotActive,
    InvalidDuration,
    Entropy,
}

impl ApprovalError {
    fn reason(self) -> &'static str {
        match self {
            Self::UnknownSession => "unknownSession",
            Self::Capacity => "capacity",
            Self::Pending => "pending",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Consumed => "consumed",
            Self::Revoked => "revoked",
            Self::RequestMismatch => "requestMismatch",
            Self::AlreadyDecided => "alreadyDecided",
            Self::NotActive => "notActive",
            Self::InvalidDuration => "invalidDuration",
            Self::Entropy => "entropyUnavailable",
        }
    }
}

impl fmt::Display for ApprovalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnknownSession => {
                "the approval token is unknown or has expired; nothing was sent to Gitea; call again without approval_token to start over"
            }
            Self::Capacity => {
                "too many approval requests are waiting; nothing was sent to Gitea; wait for existing requests to expire and try again"
            }
            Self::Pending => "human approval is still pending; nothing was sent to Gitea",
            Self::Denied => "a person denied this request; nothing was sent to Gitea",
            Self::Expired => {
                "the approval expired; nothing was sent to Gitea; call again without approval_token to start over"
            }
            Self::Consumed => {
                "this single-use approval was already used; nothing was sent to Gitea; call again without approval_token to start over"
            }
            Self::Revoked => {
                "a person revoked this approval. Nothing was sent to Gitea. Call again without approval_token to start over"
            }
            Self::RequestMismatch => {
                "this approval belongs to a different tool, different arguments, or a different caller; nothing was sent to Gitea; retry with the exact approved arguments or request fresh approval"
            }
            Self::AlreadyDecided => "this request is no longer waiting for a decision",
            Self::NotActive => "this approval is no longer active",
            Self::InvalidDuration => "choose a time period between 1 second and 24 hours",
            Self::Entropy => {
                "the operating system could not generate an approval token; nothing was sent to Gitea"
            }
        })
    }
}

impl std::error::Error for ApprovalError {}

/// Opaque credential kept by the calling host; only its SHA-256 digest is stored.
pub struct ApprovalToken(Zeroizing<String>);

impl ApprovalToken {
    /// Accepts only the exact encoded shape this server issues.
    fn parse(value: &str) -> Result<Self, ApprovalError> {
        if value.len() != ENCODED_TOKEN_LEN
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
            || URL_SAFE_NO_PAD
                .decode(value)
                .map(Zeroizing::new)
                .map_or(true, |bytes| bytes.len() != TOKEN_BYTES)
        {
            return Err(ApprovalError::UnknownSession);
        }
        Ok(Self(Zeroizing::new(value.to_owned())))
    }

    fn expose(&self) -> &str {
        &self.0
    }

    fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.0.as_bytes()).into()
    }
}

impl fmt::Debug for ApprovalToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ApprovalToken([REDACTED])")
    }
}

/// One line of the human-readable request summary. The text is checked and
/// escaped when the request is created, and is never shortened.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SummaryLine {
    pub label: String,
    pub value: String,
}

impl SummaryLine {
    pub fn new(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
        }
    }

    fn shown(&self) -> Self {
        Self::new(escape(&self.label), escape(&self.value))
    }
}

/// A summary within every limit, written the way the page shows it.
struct ShownSummary {
    heading: SummaryLine,
    lines: Vec<SummaryLine>,
    bytes: usize,
}

impl ShownSummary {
    /// Returns the limit that was exceeded, never any of the text.
    fn new(heading: &SummaryLine, summary: Vec<SummaryLine>) -> Result<Self, String> {
        if summary.len() > MAX_SUMMARY_LINES {
            return Err(format!("there are more than {MAX_SUMMARY_LINES} lines"));
        }
        let mut lines = Vec::with_capacity(summary.len());
        let heading = heading.shown();
        let mut bytes = heading.label.len() + heading.value.len();
        for line in summary {
            if line.label.len() > MAX_SUMMARY_LABEL_BYTES {
                return Err(format!(
                    "a label is longer than {MAX_SUMMARY_LABEL_BYTES} bytes"
                ));
            }
            if line.value.len() > MAX_SUMMARY_VALUE_BYTES {
                return Err(format!(
                    "a value is longer than {MAX_SUMMARY_VALUE_BYTES} bytes"
                ));
            }
            let line = line.shown();
            bytes += line.label.len() + line.value.len();
            if bytes > MAX_SUMMARY_BYTES {
                return Err(format!(
                    "the whole summary is longer than {MAX_SUMMARY_BYTES} bytes"
                ));
            }
            lines.push(line);
        }
        Ok(Self {
            heading,
            lines,
            bytes,
        })
    }
}

/// Write text so that nothing in it is invisible, reordered or ambiguous.
/// Printable ASCII stays as it is, except that a backslash is doubled. Every
/// other character, and a space at either end, becomes `\u{code}`. Because a
/// literal backslash is doubled, typed text can never look like an escape.
fn escape(text: &str) -> String {
    let first = text.len() - text.trim_start_matches(' ').len();
    let end = text.trim_end_matches(' ').len();
    let mut shown = String::with_capacity(text.len());
    for (index, character) in text.char_indices() {
        match character {
            '\\' => shown.push_str("\\\\"),
            ' ' if index >= first && index < end => shown.push(' '),
            '!'..='~' => shown.push(character),
            _ => shown.extend(character.escape_unicode()),
        }
    }
    shown
}

/// Public view of one request; never contains the token.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalView {
    pub request_id: String,
    pub tool: &'static str,
    pub state: ApprovalState,
    pub mode: Option<ApprovalMode>,
    /// What will be done, and to what.
    pub heading: Box<SummaryLine>,
    pub summary: Vec<SummaryLine>,
    pub decided_by: Option<String>,
    pub remaining_seconds: u64,
}

/// The approver's choice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Approve,
    /// Every call by the same caller that needs approval, for this long.
    ApproveFor(Duration),
    Deny,
}

struct Session {
    request_id: String,
    tool: &'static str,
    fingerprint: [u8; 32],
    caller: Value,
    heading: SummaryLine,
    summary: Vec<SummaryLine>,
    summary_bytes: usize,
    deadline: Instant,
    state: ApprovalState,
    mode: Option<ApprovalMode>,
    decided_by: Option<String>,
}

impl Session {
    fn refresh(&mut self, now: Instant) {
        if now >= self.deadline
            && matches!(self.state, ApprovalState::Pending | ApprovalState::Approved)
        {
            self.state = ApprovalState::Expired;
        }
    }

    fn view(&self, now: Instant) -> ApprovalView {
        let remaining = if matches!(self.state, ApprovalState::Pending | ApprovalState::Approved) {
            self.deadline.saturating_duration_since(now)
        } else {
            Duration::ZERO
        };
        ApprovalView {
            request_id: self.request_id.clone(),
            tool: self.tool,
            state: self.state,
            mode: self.mode,
            heading: Box::new(self.heading.clone()),
            summary: self.summary.clone(),
            decided_by: self.decided_by.clone(),
            remaining_seconds: remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0),
        }
    }
}

type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// Bounded in-memory approval state for one process.
pub struct ApprovalStore {
    limits: ApprovalLimits,
    sessions: Mutex<HashMap<[u8; 32], Session>>,
    clock: Clock,
}

type SessionGuard<'a> = std::sync::MutexGuard<'a, HashMap<[u8; 32], Session>>;

impl ApprovalStore {
    #[must_use]
    pub fn new(limits: ApprovalLimits) -> Self {
        Self::with_clock(limits, Arc::new(Instant::now))
    }

    fn with_clock(limits: ApprovalLimits, clock: Clock) -> Self {
        Self {
            limits,
            sessions: Mutex::new(HashMap::new()),
            clock,
        }
    }

    /// Lock the store, then drop every request past its retention window, so
    /// no operation sees or keeps an expired entry.
    fn lock(&self) -> (SessionGuard<'_>, Instant) {
        // A panic while holding the lock cannot leave a session half-updated:
        // every mutation replaces whole fields after all checks pass.
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = (self.clock)();
        sessions.retain(|_, session| {
            session.refresh(now);
            self.retained(session, now)
        });
        (sessions, now)
    }

    /// Finished requests stay visible for one pending window so a retry can
    /// report why it was refused, then they are dropped.
    fn retained(&self, session: &Session, now: Instant) -> bool {
        now < session.deadline + self.limits.pending_ttl
    }

    fn request(
        &self,
        tool: &'static str,
        binding: &Value,
        summary: ShownSummary,
    ) -> Result<(ApprovalToken, ApprovalView), ApprovalError> {
        let token = ApprovalToken(Zeroizing::new(random_id()?));
        let request_id = random_id()?;
        let (mut sessions, now) = self.lock();
        let held: usize = sessions.values().map(|session| session.summary_bytes).sum();
        if sessions.len() >= MAX_SESSIONS || held + summary.bytes > MAX_HELD_SUMMARY_BYTES {
            return Err(ApprovalError::Capacity);
        }
        let session = Session {
            request_id,
            tool,
            fingerprint: fingerprint(tool, binding),
            caller: binding["caller"].clone(),
            heading: summary.heading,
            summary: summary.lines,
            summary_bytes: summary.bytes,
            deadline: now + self.limits.pending_ttl,
            state: ApprovalState::Pending,
            mode: None,
            decided_by: None,
        };
        let view = session.view(now);
        sessions.insert(token.digest(), session);
        Ok((token, view))
    }

    /// Admit one attempt. A matching single approval is used up here, before
    /// the caller sends anything to Gitea, so a failed attempt still consumes
    /// it. An approval for a period admits any attempt by the same caller.
    fn admit(
        &self,
        token: &ApprovalToken,
        tool: &'static str,
        binding: &Value,
    ) -> Result<ApprovalView, (ApprovalError, Option<ApprovalView>)> {
        let (mut sessions, now) = self.lock();
        let session = sessions
            .get_mut(&token.digest())
            .ok_or((ApprovalError::UnknownSession, None))?;
        session.refresh(now);
        let timed = session.mode == Some(ApprovalMode::Timed);
        let matches = if timed {
            session.caller == binding["caller"]
        } else {
            session.fingerprint == fingerprint(tool, binding)
        };
        let refusal = match (&session.state, matches) {
            (ApprovalState::Approved, true) => None,
            // A token sent with another call is refused as a mismatch while the
            // request is still open, so the caller never shows an approver a
            // link for a request other than the one it is making.
            (ApprovalState::Approved | ApprovalState::Pending, false) => {
                Some(ApprovalError::RequestMismatch)
            }
            (ApprovalState::Pending, true) => Some(ApprovalError::Pending),
            (ApprovalState::Denied, _) => Some(ApprovalError::Denied),
            (ApprovalState::Consumed, _) => Some(ApprovalError::Consumed),
            (ApprovalState::Expired, _) => Some(ApprovalError::Expired),
            (ApprovalState::Revoked, _) => Some(ApprovalError::Revoked),
        };
        if let Some(error) = refusal {
            return Err((error, Some(session.view(now))));
        }
        if !timed {
            session.state = ApprovalState::Consumed;
            // Like a denial, a used approval is kept only for the retention
            // window.
            session.deadline = now;
        }
        Ok(session.view(now))
    }

    /// Withdraw an approval that is still active. The next call is refused.
    ///
    /// # Errors
    ///
    /// Refuses an unknown request and one without an active approval.
    pub fn revoke(&self, request_id: &str) -> Result<ApprovalView, ApprovalError> {
        let (mut sessions, now) = self.lock();
        let session = sessions
            .values_mut()
            .find(|session| session.request_id == request_id)
            .ok_or(ApprovalError::UnknownSession)?;
        if session.state != ApprovalState::Approved {
            return Err(ApprovalError::NotActive);
        }
        session.state = ApprovalState::Revoked;
        session.deadline = now;
        Ok(session.view(now))
    }

    /// Record the approver's decision on a pending request.
    ///
    /// # Errors
    ///
    /// Refuses an unknown request, one that is no longer pending, and a period
    /// outside the allowed range.
    pub fn decide(
        &self,
        request_id: &str,
        approver: &str,
        decision: Decision,
    ) -> Result<ApprovalView, ApprovalError> {
        let (mut sessions, now) = self.lock();
        let session = sessions
            .values_mut()
            .find(|session| session.request_id == request_id)
            .ok_or(ApprovalError::UnknownSession)?;
        session.refresh(now);
        if session.state != ApprovalState::Pending {
            return Err(ApprovalError::AlreadyDecided);
        }
        match decision {
            Decision::Approve => {
                session.state = ApprovalState::Approved;
                session.mode = Some(ApprovalMode::Once);
                session.deadline = now + self.limits.once_ttl;
            }
            Decision::ApproveFor(period) => {
                if period.is_zero() || period > MAX_PERIOD {
                    return Err(ApprovalError::InvalidDuration);
                }
                session.state = ApprovalState::Approved;
                session.mode = Some(ApprovalMode::Timed);
                session.deadline = now + period;
            }
            Decision::Deny => {
                session.state = ApprovalState::Denied;
                session.deadline = now;
            }
        }
        session.decided_by = Some(approver.to_owned());
        Ok(session.view(now))
    }

    /// Every retained request, oldest deadline first.
    pub fn views(&self) -> Vec<ApprovalView> {
        let (mut sessions, now) = self.lock();
        let mut entries: Vec<_> = sessions
            .values_mut()
            .map(|session| (session.deadline, session.view(now)))
            .collect();
        entries.sort_by_key(|(deadline, _)| *deadline);
        entries.into_iter().map(|(_, view)| view).collect()
    }
}

fn random_id() -> Result<String, ApprovalError> {
    let mut bytes = Zeroizing::new([0_u8; TOKEN_BYTES]);
    getrandom::fill(bytes.as_mut()).map_err(|_| ApprovalError::Entropy)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes.as_ref()))
}

/// Digest of the tool name and its canonical binding. Object keys are sorted
/// recursively so equivalent JSON with a different key order binds the same
/// way.
fn fingerprint(tool: &str, binding: &Value) -> [u8; 32] {
    let canonical =
        serde_json::to_vec(&(tool, canonicalize(binding))).expect("JSON values always serialize");
    Sha256::digest(canonical).into()
}

fn canonicalize(value: &Value) -> Value {
    match value {
        Value::Object(object) => {
            let mut keys: Vec<_> = object.keys().collect();
            keys.sort_unstable();
            Value::Object(
                keys.into_iter()
                    .map(|key| (key.clone(), canonicalize(&object[key])))
                    .collect(),
            )
        }
        Value::Array(values) => Value::Array(values.iter().map(canonicalize).collect()),
        other => other.clone(),
    }
}

/// Process-wide approval service shared by the MCP handler and the approval page.
pub struct ApprovalService {
    store: ApprovalStore,
    dashboard: Url,
}

impl ApprovalService {
    /// # Panics
    ///
    /// Panics if `public_url` cannot take a relative path, which a validated
    /// HTTP(S) origin always can.
    #[must_use]
    pub fn new(public_url: &Url, limits: ApprovalLimits) -> Self {
        Self::from_store(public_url, ApprovalStore::new(limits))
    }

    fn from_store(public_url: &Url, store: ApprovalStore) -> Self {
        let dashboard = public_url
            .join("approval")
            .expect("a validated origin accepts a relative path");
        Self { store, dashboard }
    }

    #[must_use]
    pub fn store(&self) -> &ApprovalStore {
        &self.store
    }

    /// Create a pending request for the exact tool and binding and return the
    /// refusal that carries the approval link and token. A summary that cannot
    /// be shown exactly creates no request. Nothing is sent to Gitea.
    pub(crate) fn request(
        &self,
        tool: &'static str,
        binding: &Value,
        heading: &SummaryLine,
        summary: Vec<SummaryLine>,
    ) -> CallToolResult {
        let summary = match ShownSummary::new(heading, summary) {
            Ok(summary) => summary,
            Err(limit) => return approval_not_showable(tool, &limit),
        };
        match self.store.request(tool, binding, summary) {
            Ok((token, view)) => {
                tracing::info!(
                    target: "gitea_server::diagnostics",
                    event = "human_approval",
                    kind = "requested",
                    request_id = %view.request_id,
                    tool,
                    "human approval requested"
                );
                self.refusal(
                    tool,
                    "required",
                    ApprovalError::Pending,
                    Some(&token),
                    Some(&view),
                )
            }
            Err(error) => self.refusal(tool, error.reason(), error, None, None),
        }
    }

    /// Admit one attempt with the client's token, using up a single approval. Any
    /// refusal returns the error result to send back instead of running.
    pub(crate) fn admit(
        &self,
        tool: &'static str,
        binding: &Value,
        token: &str,
    ) -> Result<(), Box<CallToolResult>> {
        let token = match ApprovalToken::parse(token) {
            Ok(token) => token,
            Err(error) => {
                return Err(Box::new(self.refusal(
                    tool,
                    error.reason(),
                    error,
                    None,
                    None,
                )));
            }
        };
        match self.store.admit(&token, tool, binding) {
            Ok(view) => {
                tracing::info!(
                    target: "gitea_server::diagnostics",
                    event = "human_approval",
                    kind = "admitted",
                    request_id = %view.request_id,
                    tool,
                    approver = view.decided_by.as_deref().unwrap_or_default(),
                    mode = ?view.mode,
                    "human approval used for one attempt"
                );
                Ok(())
            }
            Err((error, view)) => {
                // Only a request that is still pending gets its token echoed,
                // so the client can retry after the person decides.
                let echo = (error == ApprovalError::Pending).then_some(&token);
                Err(Box::new(self.refusal(
                    tool,
                    error.reason(),
                    error,
                    echo,
                    view.as_ref(),
                )))
            }
        }
    }

    fn refusal(
        &self,
        tool: &'static str,
        reason: &'static str,
        error: ApprovalError,
        token: Option<&ApprovalToken>,
        view: Option<&ApprovalView>,
    ) -> CallToolResult {
        let mut approval = json!({ "reason": reason });
        if let Some(view) = view {
            // Only the page address: a link to one request would let the caller
            // choose which request the approver looks at. A mismatched call gets
            // none, because its own request does not exist.
            if matches!(view.state, ApprovalState::Pending | ApprovalState::Approved)
                && error != ApprovalError::RequestMismatch
            {
                approval["approvalUrl"] = Value::String(self.dashboard.to_string());
            }
            approval["session"] = json!({
                "state": view.state,
                "mode": view.mode,
                "remainingSeconds": view.remaining_seconds,
            });
        }
        if let Some(token) = token {
            approval["approvalToken"] = Value::String(token.expose().to_owned());
        }
        let message = if reason == "required" {
            "human approval is required, and nothing was sent to Gitea. Ask a human approver to open approvalUrl, then retry this tool explicitly with the same arguments and approval_token set to approvalToken. If the approver chose a time period, that token also works for your other calls that need approval until the period ends. Approving never starts the work on its own".to_owned()
        } else {
            error.to_string()
        };
        let mut result = refusal_result(&json!({
            "error": {
                "code": "approval_required",
                "category": "approvalRequired",
                "tool": tool,
                "message": message,
            },
            "approval": approval,
        }));
        // An approval token is a credential, so a refusal that carries one is
        // marked sensitive like any other result that returns a credential.
        if token.is_some() {
            result.meta = Some(MetaObject(Map::from_iter([(
                crate::SENSITIVE_RESULT_META.to_owned(),
                Value::Bool(true),
            )])));
        }
        result
    }
}

/// Refusal for a gated call when the operator has not enabled human approval.
/// Gated calls never run without approval.
pub(crate) fn approval_unavailable(tool: &'static str) -> CallToolResult {
    refusal_result(&json!({
        "error": {
            "code": "approval_unavailable",
            "tool": tool,
            "message": "this call requires human approval, which is not enabled on this server; nothing was sent to Gitea",
        }
    }))
}

/// Refusal when the page could not show the call exactly.
fn approval_not_showable(tool: &'static str, limit: &str) -> CallToolResult {
    refusal_result(&json!({
        "error": {
            "code": "approval_not_showable",
            "tool": tool,
            "message": format!("this call cannot be shown in full to an approver because {limit}; no approval was requested and nothing was sent to Gitea. Ask for a smaller change, or make it by hand in Gitea"),
        }
    }))
}

fn refusal_result(payload: &Value) -> CallToolResult {
    let text = serde_json::to_string_pretty(payload).expect("JSON value must serialize");
    // Like every other tool error here, the refusal is text only: structured
    // content would have to match the tool's success schema.
    CallToolResult::error(vec![ContentBlock::text(text)])
}

#[cfg(test)]
mod tests;
