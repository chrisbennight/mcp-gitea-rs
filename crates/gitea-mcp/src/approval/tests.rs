use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::json;

use super::*;

const TOOL: &str = "test_gated_tool";

struct TestClock {
    start: Instant,
    offset_ms: Arc<AtomicU64>,
}

impl TestClock {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            offset_ms: Arc::new(AtomicU64::new(0)),
        }
    }

    fn clock(&self) -> Clock {
        let start = self.start;
        let offset = Arc::clone(&self.offset_ms);
        Arc::new(move || start + Duration::from_millis(offset.load(Ordering::SeqCst)))
    }

    fn advance(&self, duration: Duration) {
        self.offset_ms.fetch_add(
            u64::try_from(duration.as_millis()).unwrap(),
            Ordering::SeqCst,
        );
    }
}

fn limits() -> ApprovalLimits {
    ApprovalLimits {
        pending_ttl: Duration::from_mins(15),
        once_ttl: Duration::from_mins(5),
    }
}

fn service(clock: &TestClock) -> ApprovalService {
    ApprovalService::from_store(
        &Url::parse("https://approval.example.test/").unwrap(),
        ApprovalStore::with_clock(limits(), clock.clock()),
    )
}

fn heading() -> SummaryLine {
    SummaryLine::new("", "")
}

fn binding() -> Value {
    json!({"owner": "alice", "repo": "demo"})
}

fn payload(result: &CallToolResult) -> Value {
    assert_eq!(result.is_error, Some(true));
    assert!(result.structured_content.is_none());
    serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap()
}

fn request(service: &ApprovalService) -> (String, String) {
    let result = service.request(
        TOOL,
        &binding(),
        &heading(),
        vec![SummaryLine::new("repo", "demo")],
    );
    let payload = payload(&result);
    assert_eq!(payload["error"]["code"], "approval_required");
    assert_eq!(payload["error"]["category"], "approvalRequired");
    assert_eq!(payload["approval"]["reason"], "required");
    assert!(
        payload["error"]["message"]
            .as_str()
            .unwrap()
            .contains("retry this tool explicitly")
    );
    assert_eq!(payload["approval"]["session"]["state"], "pending");
    assert_eq!(payload["approval"]["session"]["remainingSeconds"], 900);
    let token = payload["approval"]["approvalToken"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        payload["approval"]["approvalUrl"],
        "https://approval.example.test/approval"
    );
    let id = request_id(service, &token);
    (token, id)
}

/// The public ID of the request that `token` belongs to.
fn request_id(service: &ApprovalService, token: &str) -> String {
    let digest = ApprovalToken::parse(token).unwrap().digest();
    service.store().lock().0[&digest].request_id.clone()
}

#[allow(clippy::needless_pass_by_value)]
fn refusal_reason(result: Box<CallToolResult>) -> String {
    payload(&result)["approval"]["reason"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn unknown_or_malformed_tokens_are_refused_without_a_new_request() {
    let clock = TestClock::new();
    let service = service(&clock);
    for token in ["", "short", &"A".repeat(43), &"!".repeat(43)] {
        let refusal = service.admit(TOOL, &binding(), token).unwrap_err();
        let payload = payload(&refusal);
        assert_eq!(payload["approval"]["reason"], "unknownSession");
        assert!(payload["approval"].get("approvalToken").is_none());
    }
    assert!(service.store().views().is_empty());
}

#[test]
fn pending_retry_is_refused_and_returns_the_same_token() {
    let clock = TestClock::new();
    let service = service(&clock);
    let (token, _) = request(&service);
    let refusal = service.admit(TOOL, &binding(), &token).unwrap_err();
    let payload = payload(&refusal);
    assert_eq!(payload["approval"]["reason"], "pending");
    assert_eq!(payload["approval"]["approvalToken"], token);
    assert_eq!(service.store().views().len(), 1);
}

#[test]
fn approval_admits_exactly_one_attempt() {
    let clock = TestClock::new();
    let service = service(&clock);
    let (token, id) = request(&service);
    let view = service
        .store()
        .decide(&id, "alice", Decision::Approve)
        .unwrap();
    assert_eq!(view.state, ApprovalState::Approved);
    assert_eq!(view.remaining_seconds, 300);
    // Equivalent arguments with a different key order bind the same way.
    service
        .admit(TOOL, &json!({"repo": "demo", "owner": "alice"}), &token)
        .unwrap();
    let refusal = payload(&service.admit(TOOL, &binding(), &token).unwrap_err());
    assert_eq!(refusal["approval"]["reason"], "consumed");
    assert_eq!(refusal["approval"]["session"]["state"], "consumed");
    assert!(refusal["approval"].get("approvalUrl").is_none());
    assert!(
        refusal["error"]["message"]
            .as_str()
            .unwrap()
            .contains("already used")
    );
}

#[test]
fn remaining_time_rounds_partial_seconds_up() {
    let clock = TestClock::new();
    let service = service(&clock);
    request(&service);
    clock.advance(Duration::from_millis(500));
    assert_eq!(service.store().views()[0].remaining_seconds, 900);
    clock.advance(Duration::from_millis(500));
    assert_eq!(service.store().views()[0].remaining_seconds, 899);
}

#[test]
fn changed_arguments_or_tool_are_refused_without_consuming() {
    let clock = TestClock::new();
    let service = service(&clock);
    let (token, id) = request(&service);
    service
        .store()
        .decide(&id, "alice", Decision::Approve)
        .unwrap();
    let changed = json!({"owner": "alice", "repo": "other"});
    assert_eq!(
        refusal_reason(service.admit(TOOL, &changed, &token).unwrap_err()),
        "requestMismatch"
    );
    assert_eq!(
        refusal_reason(service.admit("other_tool", &binding(), &token).unwrap_err()),
        "requestMismatch"
    );
    service.admit(TOOL, &binding(), &token).unwrap();
}

#[test]
fn denied_requests_cannot_be_used_or_decided_again() {
    let clock = TestClock::new();
    let service = service(&clock);
    let (token, id) = request(&service);
    let view = service
        .store()
        .decide(&id, "alice", Decision::Deny)
        .unwrap();
    assert_eq!(view.state, ApprovalState::Denied);
    assert_eq!(view.decided_by.as_deref(), Some("alice"));
    assert_eq!(
        refusal_reason(service.admit(TOOL, &binding(), &token).unwrap_err()),
        "denied"
    );
    assert!(matches!(
        service.store().decide(&id, "alice", Decision::Approve),
        Err(ApprovalError::AlreadyDecided)
    ));
}

#[test]
fn pending_requests_expire_and_cannot_then_be_approved() {
    let clock = TestClock::new();
    let service = service(&clock);
    let (token, id) = request(&service);
    clock.advance(Duration::from_mins(15));
    assert_eq!(
        refusal_reason(service.admit(TOOL, &binding(), &token).unwrap_err()),
        "expired"
    );
    assert!(matches!(
        service.store().decide(&id, "alice", Decision::Approve),
        Err(ApprovalError::AlreadyDecided)
    ));
}

#[test]
fn approvals_must_be_used_within_the_once_window() {
    let clock = TestClock::new();
    let service = service(&clock);
    let (token, id) = request(&service);
    clock.advance(Duration::from_secs(899));
    service
        .store()
        .decide(&id, "alice", Decision::Approve)
        .unwrap();
    clock.advance(Duration::from_secs(299));
    let (second_token, second_id) = request(&service);
    service
        .store()
        .decide(&second_id, "alice", Decision::Approve)
        .unwrap();
    clock.advance(Duration::from_secs(1));
    assert_eq!(
        refusal_reason(service.admit(TOOL, &binding(), &token).unwrap_err()),
        "expired"
    );
    service.admit(TOOL, &binding(), &second_token).unwrap();
}

#[test]
fn finished_requests_are_dropped_after_the_retention_window() {
    let clock = TestClock::new();
    let service = service(&clock);
    let (token, _) = request(&service);
    clock.advance(Duration::from_mins(30));
    assert_eq!(
        refusal_reason(service.admit(TOOL, &binding(), &token).unwrap_err()),
        "unknownSession"
    );
}

#[test]
fn used_approvals_are_kept_only_for_the_retention_window() {
    let clock = TestClock::new();
    let service = service(&clock);
    let (token, id) = request(&service);
    service
        .store()
        .decide(&id, "alice", Decision::Approve)
        .unwrap();
    service.admit(TOOL, &binding(), &token).unwrap();
    clock.advance(Duration::from_secs(899));
    assert_eq!(service.store().views().len(), 1);
    clock.advance(Duration::from_secs(1));
    assert_eq!(
        refusal_reason(service.admit(TOOL, &binding(), &token).unwrap_err()),
        "unknownSession"
    );
    assert!(service.store().views().is_empty());
}

#[test]
fn capacity_is_bounded_and_refuses_new_requests() {
    let clock = TestClock::new();
    let service = service(&clock);
    for _ in 0..MAX_SESSIONS {
        request(&service);
    }
    let result = service.request(TOOL, &binding(), &heading(), Vec::new());
    let payload = payload(&result);
    assert_eq!(payload["approval"]["reason"], "capacity");
    assert!(payload["approval"].get("approvalToken").is_none());
    assert_eq!(service.store().views().len(), MAX_SESSIONS);
}

#[test]
fn decisions_for_unknown_requests_are_refused() {
    let clock = TestClock::new();
    let service = service(&clock);
    assert!(matches!(
        service
            .store()
            .decide("missing", "alice", Decision::Approve),
        Err(ApprovalError::UnknownSession)
    ));
}

/// Request approval for `lines`: what the page would show, or the refusal.
fn show(service: &ApprovalService, lines: Vec<SummaryLine>) -> Result<Vec<SummaryLine>, Value> {
    let before = service.store().views().len();
    let payload = payload(&service.request(TOOL, &binding(), &heading(), lines));
    if payload["error"]["code"] != "approval_required"
        || payload["approval"]["reason"] != "required"
    {
        assert_eq!(service.store().views().len(), before, "{payload}");
        return Err(payload);
    }
    let id = request_id(
        service,
        payload["approval"]["approvalToken"].as_str().unwrap(),
    );
    let views = service.store().views();
    Ok(views
        .into_iter()
        .find(|view| view.request_id == id)
        .unwrap()
        .summary)
}

fn assert_not_showable(result: Result<Vec<SummaryLine>, Value>, limit: &str) {
    let payload = result.unwrap_err();
    assert_eq!(payload["error"]["code"], "approval_not_showable");
    assert_eq!(payload["error"]["tool"], TOOL);
    let message = payload["error"]["message"].as_str().unwrap();
    assert!(message.contains(limit), "{message}");
    assert!(message.contains("nothing was sent to Gitea"), "{message}");
    assert!(payload.get("approval").is_none());
}

#[test]
fn values_and_lines_at_the_limit_are_shown_in_full_and_one_over_is_refused() {
    let clock = TestClock::new();
    let service = service(&clock);
    let value = "a".repeat(2048);
    let label = "l".repeat(64);
    let shown = show(&service, vec![SummaryLine::new(&label, &value)]).unwrap();
    assert_eq!(shown, vec![SummaryLine::new(&label, &value)]);
    assert_not_showable(
        show(&service, vec![SummaryLine::new("v", format!("{value}a"))]),
        "a value is longer than 2048 bytes",
    );
    assert_not_showable(
        show(&service, vec![SummaryLine::new(format!("{label}l"), "x")]),
        "a label is longer than 64 bytes",
    );
    // The value limit counts bytes, not characters.
    assert_not_showable(
        show(&service, vec![SummaryLine::new("name", "é".repeat(1025))]),
        "a value is longer than 2048 bytes",
    );
    let lines = |count: usize| {
        (0..count)
            .map(|index| SummaryLine::new("line", index.to_string()))
            .collect::<Vec<_>>()
    };
    assert_eq!(show(&service, lines(64)).unwrap(), lines(64));
    assert_not_showable(show(&service, lines(65)), "more than 64 lines");
}

#[test]
fn the_whole_summary_is_bounded_as_shown() {
    let clock = TestClock::new();
    let service = service(&clock);
    // 64 full lines less their labels exactly fill the request limit.
    let full = |last: usize| {
        let mut lines = vec![SummaryLine::new("x", "a".repeat(2047)); 63];
        lines.push(SummaryLine::new("x", "a".repeat(last)));
        lines
    };
    assert_eq!(show(&service, full(2047)).unwrap().len(), 64);
    assert_not_showable(
        show(&service, full(2048)),
        "the whole summary is longer than 131072 bytes",
    );
    // Escapes are counted: these 30 KB of input are shown as 180 KB.
    assert_not_showable(
        show(
            &service,
            vec![SummaryLine::new("x", "\u{7f}".repeat(2048)); 15],
        ),
        "the whole summary is longer than 131072 bytes",
    );
}

#[test]
fn held_summaries_are_bounded_across_requests() {
    let clock = TestClock::new();
    let service = service(&clock);
    // Each request shows exactly 128 KiB, so 32 fill the 4 MiB held.
    let largest = || vec![SummaryLine::new("x", "a".repeat(2047)); 64];
    for _ in 0..32 {
        show(&service, largest()).unwrap();
    }
    let refused = show(&service, vec![SummaryLine::new("x", "a")]).unwrap_err();
    assert_eq!(refused["approval"]["reason"], "capacity");
    assert!(refused["approval"].get("approvalToken").is_none());
    // Text is released when its request is dropped.
    clock.advance(Duration::from_mins(30));
    show(&service, largest()).unwrap();
}

#[test]
fn unusual_characters_are_shown_as_escapes_that_text_cannot_imitate() {
    for (text, shown) in [
        ("line\nbreak\ttab\0", r"line\u{a}break\u{9}tab\u{0}"),
        ("\u{7f}\u{85}", r"\u{7f}\u{85}"),
        (
            "a\u{202e}b\u{2066}c\u{200f}d\u{61c}",
            r"a\u{202e}b\u{2066}c\u{200f}d\u{61c}",
        ),
        (
            "a\u{200b}b\u{200d}c\u{2060}d\u{feff}e\u{ad}",
            r"a\u{200b}b\u{200d}c\u{2060}d\u{feff}e\u{ad}",
        ),
        ("a\u{2028}b\u{a0}c", r"a\u{2028}b\u{a0}c"),
        (
            "\u{430}pp \u{3164}\u{e0041}",
            r"\u{430}pp \u{3164}\u{e0041}",
        ),
        ("  two  words  ", r"\u{20}\u{20}two  words\u{20}\u{20}"),
        (" ", r"\u{20}"),
        (r"a\u{200b}b", r"a\\u{200b}b"),
    ] {
        assert_eq!(escape(text), shown, "{text:?}");
    }
    assert_ne!(escape("a\u{200b}b"), escape(r"a\u{200b}b"));
}

#[test]
fn a_restart_drops_approved_requests() {
    let clock = TestClock::new();
    let before = service(&clock);
    let (token, id) = request(&before);
    before
        .store()
        .decide(&id, "alice", Decision::Approve)
        .unwrap();
    let after = service(&clock);
    assert_eq!(
        refusal_reason(after.admit(TOOL, &binding(), &token).unwrap_err()),
        "unknownSession"
    );
}

#[test]
fn approval_events_are_logged_without_the_token() {
    let logs = crate::tests::process_logs();
    let clock = TestClock::new();
    let service = service(&clock);
    let (token, id) = request(&service);
    service
        .store()
        .decide(&id, "alice", Decision::Approve)
        .unwrap();
    service.admit(TOOL, &binding(), &token).unwrap();
    let output = logs.text();
    let ours: Vec<_> = output.lines().filter(|line| line.contains(&id)).collect();
    assert!(
        ours.iter().any(|line| line.contains("kind=\"requested\"")),
        "{output}"
    );
    assert!(
        ours.iter().any(|line| line.contains("kind=\"admitted\"")),
        "{output}"
    );
    assert!(!output.contains(&token));
}

#[test]
fn token_debug_output_is_redacted() {
    let clock = TestClock::new();
    let service = service(&clock);
    let (token, _) = request(&service);
    let parsed = ApprovalToken::parse(&token).unwrap();
    assert_eq!(format!("{parsed:?}"), "ApprovalToken([REDACTED])");
}

#[test]
fn unavailable_approval_refuses_the_gated_tool() {
    let payload = payload(&approval_unavailable(TOOL));
    assert_eq!(payload["error"]["code"], "approval_unavailable");
    assert_eq!(payload["error"]["tool"], TOOL);
}

/// Approve a request by alice for `period`; returns the token and request ID.
fn timed_approval(service: &ApprovalService, period: Duration) -> (String, String) {
    let first = json!({"call": {"repo": "demo"}, "caller": "alice"});
    let asked = payload(&service.request(TOOL, &first, &heading(), Vec::new()));
    let token = asked["approval"]["approvalToken"].as_str().unwrap();
    let id = request_id(service, token);
    let view = service
        .store()
        .decide(&id, "carol", Decision::ApproveFor(period))
        .unwrap();
    assert_eq!(view.mode, Some(ApprovalMode::Timed));
    (token.to_owned(), id)
}

/// A call with other arguments than the approved one.
fn other_call(caller: &str) -> Value {
    json!({"call": {"repo": "other"}, "caller": caller})
}

#[test]
fn a_timed_approval_covers_any_call_by_the_same_caller_until_it_ends() {
    let clock = TestClock::new();
    let service = service(&clock);
    let (token, _) = timed_approval(&service, Duration::from_hours(1));
    for tool in [TOOL, "other_tool", TOOL] {
        service.admit(tool, &other_call("alice"), &token).unwrap();
    }
    assert_eq!(
        refusal_reason(service.admit(TOOL, &other_call("bob"), &token).unwrap_err()),
        "requestMismatch"
    );
    // Use does not extend it.
    clock.advance(Duration::from_secs(3599));
    service.admit(TOOL, &other_call("alice"), &token).unwrap();
    clock.advance(Duration::from_secs(1));
    let refusal = service
        .admit(TOOL, &other_call("alice"), &token)
        .unwrap_err();
    assert_eq!(refusal_reason(refusal), "expired");
}

#[test]
fn revoking_refuses_the_next_call() {
    let clock = TestClock::new();
    let service = service(&clock);
    let (token, id) = timed_approval(&service, Duration::from_hours(1));
    service.admit(TOOL, &other_call("alice"), &token).unwrap();
    let store = service.store();
    assert_eq!(store.revoke(&id).unwrap().state, ApprovalState::Revoked);
    assert_eq!(store.revoke(&id).unwrap_err(), ApprovalError::NotActive);
    let refusal = service
        .admit(TOOL, &other_call("alice"), &token)
        .unwrap_err();
    assert_eq!(refusal_reason(refusal), "revoked");
}

#[test]
fn a_period_must_be_within_the_allowed_range() {
    let clock = TestClock::new();
    let service = service(&clock);
    let (_, id) = request(&service);
    let decide = |period| {
        service
            .store()
            .decide(&id, "carol", Decision::ApproveFor(period))
    };
    for period in [Duration::ZERO, MAX_PERIOD + Duration::from_secs(1)] {
        assert_eq!(decide(period).unwrap_err(), ApprovalError::InvalidDuration);
    }
    decide(MAX_PERIOD).unwrap();
}
