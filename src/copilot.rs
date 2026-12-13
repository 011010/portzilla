//! GitHub Copilot CLI adapter for the kill-guard.
//!
//! Copilot CLI's `preToolUse` hook receives the pending tool call and can deny
//! it from stdout JSON (`permissionDecision: "allow" | "deny" | "ask"`, plus
//! `permissionDecisionReason`). Both payload dialects are supported:
//!
//! - camelCase, configured as `preToolUse`: `sessionId`, `toolName`,
//!   `toolArgs`.
//! - VS Code-compatible, configured as `PreToolUse`: `session_id`,
//!   `tool_name`, `tool_input` (the Claude tool names, e.g. `Bash`).
//!
//! # Always exit 0
//!
//! Copilot CLI command hooks are documented as **fail-closed on errors**: a
//! crash or any non-zero exit denies the tool call even when stdout says
//! `allow`. Portzilla is fail-open by design, so this adapter never relies on
//! an exit code: it always prints a decision JSON and exits 0. Under the
//! default policy a portzilla-side failure prints `allow`; under
//! `PORTZILLA_FAIL_CLOSED=1` it prints `deny`.
//!
//! # Own-lease recognition
//!
//! The session id reaches the hook payload, but the docs do not document a
//! variable exposing it to the agent's own shell commands, so own-lease
//! recognition is not available. Foreign-lease protection works fully.

use crate::guard::{GuardAuditDraft, Verdict};
use crate::hook_common::{EvaluationRequest, evaluate_with_evidence};
use crate::lease::{Lease, PidChecker};
use serde::{Deserialize, Serialize};

/// What the caller prints and how it exits. Copilot's contract makes a
/// non-zero exit a deny, so the exit code is always 0 and the verdict is
/// always the JSON.
pub struct HookOutcome {
    pub stdout_json: String,
    pub stderr_note: Option<String>,
    pub(crate) audit: Option<GuardAuditDraft>,
}

#[derive(Debug, Serialize)]
struct DecisionResponse {
    #[serde(rename = "permissionDecision")]
    permission_decision: &'static str,
    #[serde(
        rename = "permissionDecisionReason",
        skip_serializing_if = "Option::is_none"
    )]
    permission_decision_reason: Option<String>,
}

fn decision_json(decision: &'static str, reason: Option<String>) -> String {
    serde_json::to_string(&DecisionResponse {
        permission_decision: decision,
        permission_decision_reason: reason,
    })
    .expect("DecisionResponse always serializes")
}

/// The deny JSON for a portzilla-side failure under fail-closed mode.
pub fn fail_closed_response(reason: &str) -> String {
    decision_json("deny", Some(reason.to_string()))
}

fn failure_outcome(fail_closed: bool, message: &str) -> HookOutcome {
    if fail_closed {
        return HookOutcome {
            stdout_json: fail_closed_response(message),
            stderr_note: None,
            audit: None,
        };
    }
    HookOutcome {
        stdout_json: decision_json("allow", None),
        stderr_note: Some(format!(
            "portzilla hook copilot: {message}, failing open (allow)"
        )),
        audit: None,
    }
}

/// The union of both documented payload dialects. Every field is optional so
/// either casing parses; the first present spelling wins.
#[derive(Debug, Deserialize)]
struct CopilotInput {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default, rename = "sessionId")]
    session_id_camel: Option<String>,
    #[serde(default)]
    tool_name: Option<String>,
    #[serde(default, rename = "toolName")]
    tool_name_camel: Option<String>,
    #[serde(default)]
    tool_input: Option<serde_json::Value>,
    #[serde(default, rename = "toolArgs")]
    tool_args: Option<serde_json::Value>,
}

impl CopilotInput {
    fn session(&self) -> Option<&str> {
        self.session_id
            .as_deref()
            .or(self.session_id_camel.as_deref())
    }

    fn tool(&self) -> Option<&str> {
        self.tool_name
            .as_deref()
            .or(self.tool_name_camel.as_deref())
    }

    /// The shell command, wherever the dialect put it: `tool_input.command`
    /// (snake_case) or `toolArgs` (an object with `command`, or the command
    /// string itself).
    fn command(&self) -> Option<&str> {
        if let Some(command) = self
            .tool_input
            .as_ref()
            .and_then(|input| input.get("command"))
            .and_then(|command| command.as_str())
        {
            return Some(command);
        }
        match self.tool_args.as_ref()? {
            serde_json::Value::String(command) => Some(command),
            args => args.get("command")?.as_str(),
        }
    }
}

/// True for the shell tools of either dialect (`bash`, `powershell`, and
/// their Claude names `Bash`/`PowerShell`).
fn is_shell_tool(tool: &str) -> bool {
    tool.eq_ignore_ascii_case("bash") || tool.eq_ignore_ascii_case("powershell")
}

/// Fail-open wrapper kept for parity with the other adapters' in-process
/// unit tests; `main.rs` calls [`handle_with_policy`].
#[allow(dead_code)]
pub fn handle(raw_input: &str, leases: &[Lease], checker: &dyn PidChecker) -> HookOutcome {
    handle_with_policy(raw_input, leases, checker, false)
}

/// Handles one `preToolUse` invocation. Parses either dialect, runs a shell
/// command through `hook_common::evaluate`, and renders Copilot's decision
/// JSON. Never signals through the exit code (see the module doc).
pub fn handle_with_policy(
    raw_input: &str,
    leases: &[Lease],
    checker: &dyn PidChecker,
    fail_closed: bool,
) -> HookOutcome {
    let input: CopilotInput = match serde_json::from_str(raw_input) {
        Ok(input) => input,
        Err(err) => {
            return failure_outcome(
                fail_closed,
                &format!("could not parse hook input JSON: {err}"),
            );
        }
    };

    let Some(tool) = input.tool() else {
        return failure_outcome(fail_closed, "hook input had no tool name");
    };
    if !is_shell_tool(tool) {
        // Not a shell call: nothing for the kill-guard to check, and an
        // explicit allow keeps Copilot's fail-closed default from denying.
        return HookOutcome {
            stdout_json: decision_json("allow", None),
            stderr_note: None,
            audit: None,
        };
    }

    let Some(command) = input.command() else {
        return failure_outcome(fail_closed, "shell tool call had no command argument");
    };

    let evaluation = evaluate_with_evidence(EvaluationRequest {
        command,
        session: input.session(),
        leases,
        checker,
    });
    match evaluation.verdict {
        Verdict::Allow => HookOutcome {
            stdout_json: decision_json("allow", None),
            stderr_note: None,
            audit: evaluation.evidence,
        },
        Verdict::Deny { explanation, .. } => HookOutcome {
            stdout_json: decision_json("deny", Some(explanation)),
            stderr_note: None,
            audit: evaluation.evidence,
        },
        Verdict::Warn { explanation } => HookOutcome {
            // Allow with the reason attached: Copilot has no documented
            // non-blocking model-visible warn channel, and "ask" would block
            // on a human.
            stdout_json: decision_json("allow", Some(format!("portzilla: {explanation}"))),
            stderr_note: None,
            audit: evaluation.evidence,
        },
    }
}

/// The hook configuration fragment printed by `portzilla init copilot`.
pub const CONFIG_SNIPPET: &str = r#"{
  "version": 1,
  "hooks": {
    "PreToolUse": [
      {
        "type": "command",
        "matcher": "Bash",
        "command": "portzilla hook copilot",
        "timeoutSec": 10
      }
    ]
  }
}"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lease::Lease;
    use crate::lease::test_support::AlwaysAlive;

    fn lease(port: u16, pid: u32, tag: &str) -> Lease {
        Lease::new(port, pid, tag, None)
    }

    fn response_json(outcome: &HookOutcome) -> serde_json::Value {
        serde_json::from_str(&outcome.stdout_json).expect("stdout_json must be valid JSON")
    }

    fn snake_input(command: &str) -> String {
        serde_json::json!({
            "hook_event_name": "PreToolUse",
            "session_id": "abc123",
            "cwd": "/tmp",
            "tool_name": "Bash",
            "tool_input": { "command": command }
        })
        .to_string()
    }

    fn camel_input(command: &str) -> String {
        serde_json::json!({
            "sessionId": "abc123",
            "cwd": "/tmp",
            "toolName": "bash",
            "toolArgs": { "command": command }
        })
        .to_string()
    }

    #[test]
    fn denies_kill_of_a_foreign_live_lease_in_both_dialects() {
        let leases = vec![lease(3000, 1234, "dev-server")];
        for input in [snake_input("kill 1234"), camel_input("kill 1234")] {
            let outcome = handle(&input, &leases, &AlwaysAlive);
            let json = response_json(&outcome);
            assert_eq!(json["permissionDecision"], "deny");
            assert!(
                json["permissionDecisionReason"]
                    .as_str()
                    .unwrap()
                    .contains("dev-server")
            );
        }
    }

    #[test]
    fn allows_kill_of_unleased_pid_with_an_explicit_allow() {
        let outcome = handle(&snake_input("kill 9999"), &[], &AlwaysAlive);
        assert_eq!(response_json(&outcome)["permissionDecision"], "allow");
        assert!(outcome.stderr_note.is_none());
    }

    #[test]
    fn non_shell_tool_is_an_explicit_allow() {
        let input = serde_json::json!({
            "sessionId": "abc123",
            "toolName": "read",
            "toolArgs": { "path": "README.md" }
        })
        .to_string();
        let outcome = handle(&input, &[], &AlwaysAlive);
        assert_eq!(response_json(&outcome)["permissionDecision"], "allow");
    }

    #[test]
    fn malformed_json_fails_open_with_an_allow_and_a_stderr_note() {
        let outcome = handle("{ not json", &[], &AlwaysAlive);
        assert_eq!(response_json(&outcome)["permissionDecision"], "allow");
        assert!(
            outcome
                .stderr_note
                .is_some_and(|note| note.contains("failing open"))
        );
    }

    #[test]
    fn fail_closed_policy_denies_on_malformed_json() {
        let outcome = handle_with_policy("{ not json", &[], &AlwaysAlive, true);
        assert_eq!(response_json(&outcome)["permissionDecision"], "deny");
        assert!(outcome.stderr_note.is_none());
    }

    #[test]
    fn warn_on_process_name_kill_rides_an_allow_with_the_reason() {
        let outcome = handle(&snake_input("pkill node"), &[], &AlwaysAlive);
        let json = response_json(&outcome);
        assert_eq!(json["permissionDecision"], "allow");
        assert!(
            json["permissionDecisionReason"]
                .as_str()
                .unwrap()
                .contains("node")
        );
    }

    #[test]
    fn config_snippet_registers_pretooluse_with_the_bash_matcher() {
        assert!(CONFIG_SNIPPET.contains(r#""version": 1"#));
        assert!(CONFIG_SNIPPET.contains(r#""PreToolUse""#));
        assert!(CONFIG_SNIPPET.contains(r#""matcher": "Bash""#));
        assert!(CONFIG_SNIPPET.contains(r#""command": "portzilla hook copilot""#));
    }
}
