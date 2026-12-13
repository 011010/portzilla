//! Junie (JetBrains CLI) adapter for the kill-guard.
//!
//! Junie's `PreToolUse` payload is Claude Code-shaped (`hook_event_name`,
//! `session_id` when the session provides it, `tool_name`, `tool_input`) and
//! its JSON response is its own: `{ decision, reason, updatedInput,
//! additionalContext }`, with exit code 2 as an unconditional block. This
//! adapter renders the deny and warn decisions in that shape.
//!
//! # Warn is model-visible
//!
//! `additionalContext` on `PreToolUse` stdout is documented as added to the
//! model context for that tool step, so a [`Verdict::Warn`] rides a
//! `decision: "allow"` with `additionalContext` instead of being dropped.
//!
//! # Own-lease recognition
//!
//! The session id reaches the hook payload, but the docs do not document a
//! variable exposing it to the agent's own shell commands, so own-lease
//! recognition is not available. Foreign-lease protection works fully.
//!
//! # Fail-open, concretely
//!
//! Junie's default for a failing `PreToolUse` hook is to log a warning and
//! proceed. This adapter keeps that: a portzilla-side failure prints a
//! stderr diagnostic and exits 0 with no decision. `blockOnError` in the hook
//! config (plus `PORTZILLA_FAIL_CLOSED=1`) opts into the other end.
//!
//! Reference: <https://junie.jetbrains.com/docs/junie-cli-hooks.html>.

use crate::guard::{GuardAuditDraft, Verdict};
use crate::hook_common::{EvaluationRequest, evaluate_with_evidence};
use crate::lease::{Lease, PidChecker};
use serde::{Deserialize, Serialize};

/// What the caller prints. Exit code is always 0: a deny is the JSON
/// decision, not the exit status, so a warn and an allow can share the same
/// clean exit.
pub struct HookOutcome {
    pub stdout_text: Option<String>,
    pub stderr_note: Option<String>,
    pub(crate) audit: Option<GuardAuditDraft>,
}

#[derive(Debug, Serialize)]
struct DecisionResponse {
    decision: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(
        rename = "additionalContext",
        skip_serializing_if = "Option::is_none"
    )]
    additional_context: Option<String>,
}

fn decision_json(
    decision: &'static str,
    reason: Option<String>,
    additional_context: Option<String>,
) -> String {
    serde_json::to_string(&DecisionResponse {
        decision,
        reason,
        additional_context,
    })
    .expect("DecisionResponse always serializes")
}

/// The deny JSON for a portzilla-side failure under fail-closed mode.
pub fn fail_closed_response(reason: &str) -> String {
    decision_json("deny", Some(reason.to_string()), None)
}

fn failure_outcome(fail_closed: bool, message: &str) -> HookOutcome {
    if fail_closed {
        return HookOutcome {
            stdout_text: Some(fail_closed_response(message)),
            stderr_note: None,
            audit: None,
        };
    }
    HookOutcome {
        stdout_text: None,
        stderr_note: Some(format!(
            "portzilla hook junie: {message}, failing open (allow)"
        )),
        audit: None,
    }
}

#[derive(Debug, Deserialize)]
struct PreToolUseInput {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    tool_name: Option<String>,
    #[serde(default)]
    tool_input: Option<ToolInput>,
}

#[derive(Debug, Deserialize)]
struct ToolInput {
    #[serde(default)]
    command: Option<String>,
}

fn is_shell_tool(tool: &str) -> bool {
    tool.eq_ignore_ascii_case("bash") || tool.eq_ignore_ascii_case("powershell")
}

/// Fail-open wrapper kept for parity with the other adapters' in-process
/// unit tests; `main.rs` calls [`handle_with_policy`].
#[allow(dead_code)]
pub fn handle(raw_input: &str, leases: &[Lease], checker: &dyn PidChecker) -> HookOutcome {
    handle_with_policy(raw_input, leases, checker, false)
}

/// Handles one `PreToolUse` invocation: parses the payload, and if it is a
/// shell call, evaluates the command through `hook_common::evaluate`.
pub fn handle_with_policy(
    raw_input: &str,
    leases: &[Lease],
    checker: &dyn PidChecker,
    fail_closed: bool,
) -> HookOutcome {
    let input: PreToolUseInput = match serde_json::from_str(raw_input) {
        Ok(input) => input,
        Err(err) => {
            return failure_outcome(
                fail_closed,
                &format!("could not parse hook input JSON: {err}"),
            );
        }
    };

    let Some(tool) = input.tool_name.as_deref() else {
        return HookOutcome {
            stdout_text: None,
            stderr_note: None,
            audit: None,
        };
    };
    if !is_shell_tool(tool) {
        return HookOutcome {
            stdout_text: None,
            stderr_note: None,
            audit: None,
        };
    }

    let Some(command) = input.tool_input.and_then(|tool| tool.command) else {
        return failure_outcome(fail_closed, "shell tool call had no tool_input.command");
    };

    let evaluation = evaluate_with_evidence(EvaluationRequest {
        command: &command,
        session: input.session_id.as_deref(),
        leases,
        checker,
    });
    match evaluation.verdict {
        Verdict::Allow => HookOutcome {
            stdout_text: None,
            stderr_note: None,
            audit: evaluation.evidence,
        },
        Verdict::Deny { explanation, .. } => HookOutcome {
            stdout_text: Some(decision_json("deny", Some(explanation), None)),
            stderr_note: None,
            audit: evaluation.evidence,
        },
        Verdict::Warn { explanation } => HookOutcome {
            stdout_text: Some(decision_json(
                "allow",
                None,
                Some(format!("portzilla: {explanation}")),
            )),
            stderr_note: None,
            audit: evaluation.evidence,
        },
    }
}

/// The `~/.junie/config.json` fragment printed by `portzilla init junie`.
pub const CONFIG_SNIPPET: &str = r#"{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|powershell",
        "hooks": [
          {
            "type": "command",
            "command": "portzilla hook junie",
            "timeout": 10
          }
        ]
      }
    ]
  }
}"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lease::Lease;
    use crate::lease::test_support::{AlwaysAlive, AlwaysDead};

    fn lease(port: u16, pid: u32, tag: &str) -> Lease {
        Lease::new(port, pid, tag, None)
    }

    fn lease_with_session(port: u16, pid: u32, tag: &str, session: &str) -> Lease {
        Lease::new(port, pid, tag, Some(session.to_string()))
    }

    fn bash_input(command: &str) -> String {
        bash_input_with_session(command, "abc123")
    }

    fn bash_input_with_session(command: &str, session_id: &str) -> String {
        serde_json::json!({
            "hook_event_name": "PreToolUse",
            "session_id": session_id,
            "tool_name": "Bash",
            "tool_input": { "command": command, "run_in_background": false, "timeout": 30 }
        })
        .to_string()
    }

    fn json_of(outcome: &HookOutcome) -> serde_json::Value {
        serde_json::from_str(outcome.stdout_text.as_deref().unwrap()).unwrap()
    }

    #[test]
    fn denies_kill_of_a_foreign_live_lease_with_a_deny_decision() {
        let leases = vec![lease(3000, 1234, "dev-server")];
        let outcome = handle(&bash_input("kill 1234"), &leases, &AlwaysAlive);

        let json = json_of(&outcome);
        assert_eq!(json["decision"], "deny");
        assert!(json["reason"].as_str().unwrap().contains("dev-server"));
        assert!(outcome.stderr_note.is_none());
    }

    #[test]
    fn allows_kill_of_unleased_pid_silently() {
        let outcome = handle(&bash_input("kill 9999"), &[], &AlwaysAlive);
        assert!(outcome.stdout_text.is_none());
        assert!(outcome.stderr_note.is_none());
    }

    #[test]
    fn allows_kill_of_a_dead_lease() {
        let leases = vec![lease(3000, 1234, "dev-server")];
        let outcome = handle(&bash_input("kill 1234"), &leases, &AlwaysDead);
        assert!(outcome.stdout_text.is_none());
    }

    #[test]
    fn allows_kill_of_a_lease_owned_by_the_same_session() {
        let leases = vec![lease_with_session(3000, 1234, "dev-server", "session-mine")];
        let outcome = handle(
            &bash_input_with_session("kill 1234", "session-mine"),
            &leases,
            &AlwaysAlive,
        );
        assert!(outcome.stdout_text.is_none());
    }

    #[test]
    fn warn_reaches_the_model_through_additional_context() {
        let outcome = handle(&bash_input("pkill node"), &[], &AlwaysAlive);
        let json = json_of(&outcome);
        assert_eq!(json["decision"], "allow");
        assert!(
            json["additionalContext"]
                .as_str()
                .unwrap()
                .contains("node")
        );
    }

    #[test]
    fn malformed_json_fails_open_with_a_stderr_note() {
        let outcome = handle("{ not json", &[], &AlwaysAlive);
        assert!(outcome.stdout_text.is_none());
        assert!(
            outcome
                .stderr_note
                .is_some_and(|note| note.contains("failing open"))
        );
    }

    #[test]
    fn fail_closed_policy_denies_on_malformed_json() {
        let outcome = handle_with_policy("{ not json", &[], &AlwaysAlive, true);
        assert_eq!(json_of(&outcome)["decision"], "deny");
    }

    #[test]
    fn config_snippet_registers_pretooluse_on_the_shell_matchers() {
        assert!(CONFIG_SNIPPET.contains(r#""PreToolUse""#));
        assert!(CONFIG_SNIPPET.contains(r#""matcher": "Bash|powershell""#));
        assert!(CONFIG_SNIPPET.contains(r#""command": "portzilla hook junie""#));
    }
}
