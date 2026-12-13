//! Goose adapter for the kill-guard.
//!
//! Goose follows the Open Plugins hooks specification: hooks live in a plugin
//! directory (`~/.agents/plugins/<name>/hooks/hooks.json` or the project's
//! `.agents/plugins/...`) and receive a JSON payload on stdin. `PreToolUse` is
//! one of the two events that can block a tool call:
//!
//! - exit 2 → block, reason from stderr
//! - `{"decision":"block","reason":...}` on stdout → block
//! - exit 0 with empty stdout → allow
//!
//! This adapter uses the exit-code channel (like Kimi and Windsurf): the
//! reason is plain stderr, with no JSON parse between Portzilla's verdict and
//! Goose's runner.
//!
//! # Own-lease recognition
//!
//! Goose exposes `AGENT_SESSION_ID` to the shell commands run by the Developer
//! extension, and the hook payload carries the same `session_id`. A lease
//! claimed with `--session "$AGENT_SESSION_ID"` is therefore recognized as the
//! caller's own.
//!
//! # Fail-open, concretely
//!
//! `on_failure` defaults to `allow` in goose, which composes with Portzilla's
//! fail-open principle: every Portzilla-side failure here resolves to exit 0
//! with a stderr diagnostic. Set `on_failure: "block"` in hooks.json *and*
//! `PORTZILLA_FAIL_CLOSED=1` if you want the other end of the tradeoff.

use crate::guard::{GuardAuditDraft, Verdict};
use crate::hook_common::{EvaluationRequest, evaluate_with_evidence};
use crate::lease::{Lease, PidChecker};
use serde::Deserialize;

const EXIT_BLOCK: i32 = 2;

/// What the caller (`main.rs`) should do: print `stdout_text` if present,
/// print `stderr_note` if present, and exit with `exit_code`. Exit 2 blocks the
/// tool call; 0 allows.
pub struct HookOutcome {
    pub stdout_text: Option<String>,
    pub stderr_note: Option<String>,
    pub exit_code: i32,
    pub(crate) audit: Option<GuardAuditDraft>,
}

impl HookOutcome {
    fn allow_silent() -> Self {
        Self {
            stdout_text: None,
            stderr_note: None,
            exit_code: 0,
            audit: None,
        }
    }

    fn allow_with_note(note: impl Into<String>) -> Self {
        Self {
            stdout_text: None,
            stderr_note: Some(note.into()),
            exit_code: 0,
            audit: None,
        }
    }

    fn deny_with_reason(reason: String) -> Self {
        Self {
            stdout_text: None,
            stderr_note: Some(reason),
            exit_code: EXIT_BLOCK,
            audit: None,
        }
    }
}

/// The subset of goose's `PreToolUse` payload this adapter reads.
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

/// The shell tool's name in goose's Developer extension (exposed without the
/// extension namespace prefix).
const SHELL_TOOL_NAME: &str = "shell";

/// True for `shell` and for namespaced variants such as `developer__shell`,
/// in case a distribution stops stripping the prefix.
fn is_shell_tool(tool: &str) -> bool {
    tool.eq_ignore_ascii_case(SHELL_TOOL_NAME)
        || tool
            .rsplit("__")
            .next()
            .is_some_and(|bare| bare.eq_ignore_ascii_case(SHELL_TOOL_NAME))
}

/// Fail-open wrapper kept for parity with the other adapters' in-process
/// unit tests; `main.rs` calls [`handle_with_policy`].
#[allow(dead_code)]
pub fn handle(raw_input: &str, leases: &[Lease], checker: &dyn PidChecker) -> HookOutcome {
    handle_with_policy(raw_input, leases, checker, false)
}

/// Handles one `PreToolUse` invocation: parses the payload, and if it is a
/// shell call, evaluates the command through `hook_common::evaluate` against
/// `leases`.
pub fn handle_with_policy(
    raw_input: &str,
    leases: &[Lease],
    checker: &dyn PidChecker,
    fail_closed: bool,
) -> HookOutcome {
    let input: PreToolUseInput = match serde_json::from_str(raw_input) {
        Ok(input) => input,
        Err(err) => {
            if fail_closed {
                return HookOutcome::deny_with_reason(format!(
                    "portzilla: could not parse hook input JSON: {err}"
                ));
            }
            return HookOutcome::allow_with_note(format!(
                "portzilla hook goose: could not parse hook input JSON, failing open (allow): {err}"
            ));
        }
    };

    let Some(tool) = input.tool_name.as_deref() else {
        return HookOutcome::allow_silent();
    };
    if !is_shell_tool(tool) {
        return HookOutcome::allow_silent();
    }

    let Some(command) = input.tool_input.and_then(|tool| tool.command) else {
        if fail_closed {
            return HookOutcome::deny_with_reason(
                "portzilla: shell tool call had no tool_input.command".to_string(),
            );
        }
        return HookOutcome::allow_with_note(
            "portzilla hook goose: shell tool call had no tool_input.command, failing open (allow)"
                .to_string(),
        );
    };

    let evaluation = evaluate_with_evidence(EvaluationRequest {
        command: &command,
        session: input.session_id.as_deref(),
        leases,
        checker,
    });
    match evaluation.verdict {
        Verdict::Allow => HookOutcome::allow_silent(),
        Verdict::Deny { explanation, .. } => HookOutcome {
            audit: evaluation.evidence,
            ..HookOutcome::deny_with_reason(explanation)
        },
        Verdict::Warn { explanation } => HookOutcome {
            // No documented non-blocking model-visible channel on this
            // event: the warning rides stderr on exit 0 and never blocks.
            audit: evaluation.evidence,
            ..HookOutcome::allow_with_note(format!("portzilla: {explanation}"))
        },
    }
}

/// The `hooks/hooks.json` fragment printed by `portzilla init goose`. It lives
/// inside a plugin directory alongside a `plugin.json` manifest.
pub const CONFIG_SNIPPET: &str = r#"{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "^shell$",
        "hooks": [
          {
            "type": "command",
            "command": "portzilla hook goose",
            "timeout": 10
          }
        ]
      }
    ]
  }
}"#;

/// The minimal plugin manifest that must sit next to the hooks directory.
pub const PLUGIN_MANIFEST: &str = r#"{
  "name": "portzilla",
  "version": "0.1.0",
  "description": "Kill-guard for leased localhost ports"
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

    fn shell_input(command: &str) -> String {
        shell_input_with_session(command, "abc123")
    }

    fn shell_input_with_session(command: &str, session_id: &str) -> String {
        serde_json::json!({
            "event": "PreToolUse",
            "session_id": session_id,
            "matcher_context": "shell",
            "tool_name": "shell",
            "tool_input": { "command": command },
            "working_dir": "/tmp",
            "tool_call_id": "call_01"
        })
        .to_string()
    }

    #[test]
    fn denies_kill_of_a_foreign_live_lease_with_exit_2_and_stderr() {
        let leases = vec![lease(3000, 1234, "dev-server")];
        let outcome = handle(&shell_input("kill 1234"), &leases, &AlwaysAlive);

        assert_eq!(outcome.exit_code, 2);
        assert!(outcome.stdout_text.is_none());
        let note = outcome.stderr_note.expect("deny carries a reason");
        assert!(note.contains("3000"));
        assert!(note.contains("dev-server"));
    }

    #[test]
    fn allows_kill_of_unleased_pid_silently() {
        let outcome = handle(&shell_input("kill 9999"), &[], &AlwaysAlive);
        assert_eq!(outcome.exit_code, 0);
        assert!(outcome.stdout_text.is_none());
        assert!(outcome.stderr_note.is_none());
    }

    #[test]
    fn allows_kill_of_a_dead_lease() {
        let leases = vec![lease(3000, 1234, "dev-server")];
        let outcome = handle(&shell_input("kill 1234"), &leases, &AlwaysDead);
        assert_eq!(outcome.exit_code, 0);
    }

    #[test]
    fn allows_kill_of_a_lease_owned_by_the_same_session() {
        let leases = vec![lease_with_session(3000, 1234, "dev-server", "session-mine")];
        let outcome = handle(
            &shell_input_with_session("kill 1234", "session-mine"),
            &leases,
            &AlwaysAlive,
        );
        assert_eq!(outcome.exit_code, 0);
        assert!(outcome.stderr_note.is_none());
    }

    #[test]
    fn denies_kill_of_a_lease_owned_by_a_different_session() {
        let leases = vec![lease_with_session(
            3000,
            1234,
            "dev-server",
            "session-theirs",
        )];
        let outcome = handle(
            &shell_input_with_session("kill 1234", "session-mine"),
            &leases,
            &AlwaysAlive,
        );
        assert_eq!(outcome.exit_code, 2);
    }

    #[test]
    fn namespaced_shell_tool_name_is_recognized() {
        let input = serde_json::json!({
            "session_id": "abc123",
            "tool_name": "developer__shell",
            "tool_input": { "command": "kill 1234" }
        })
        .to_string();
        let leases = vec![lease(3000, 1234, "dev-server")];
        assert_eq!(handle(&input, &leases, &AlwaysAlive).exit_code, 2);
    }

    #[test]
    fn malformed_json_fails_open_with_a_stderr_note() {
        let outcome = handle("{ not json", &[], &AlwaysAlive);
        assert_eq!(outcome.exit_code, 0);
        assert!(
            outcome
                .stderr_note
                .is_some_and(|note| note.contains("failing open"))
        );
    }

    #[test]
    fn fail_closed_policy_denies_on_malformed_json() {
        let outcome = handle_with_policy("{ not json", &[], &AlwaysAlive, true);
        assert_eq!(outcome.exit_code, 2);
        assert!(outcome.stderr_note.is_some());
    }

    #[test]
    fn warn_on_process_name_kill_exits_0_with_stderr_warning() {
        let outcome = handle(&shell_input("pkill node"), &[], &AlwaysAlive);
        assert_eq!(outcome.exit_code, 0);
        assert!(
            outcome
                .stderr_note
                .is_some_and(|note| note.contains("node"))
        );
    }

    #[test]
    fn config_snippet_registers_pretooluse_on_the_shell_matcher() {
        assert!(CONFIG_SNIPPET.contains(r#""PreToolUse""#));
        assert!(CONFIG_SNIPPET.contains(r#""matcher": "^shell$""#));
        assert!(CONFIG_SNIPPET.contains(r#""command": "portzilla hook goose""#));
        assert!(PLUGIN_MANIFEST.contains(r#""name": "portzilla""#));
    }
}
