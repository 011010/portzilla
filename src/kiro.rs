//! Kiro adapter for the kill-guard.
//!
//! Kiro hooks are standalone `.kiro/hooks/<id>.json` files (global
//! `~/.kiro/hooks/` in CLI V3) with a `trigger`, an optional `matcher` and a
//! command action. `PreToolUse` fires before a tool call with a payload of
//! `{ hook_event_name, cwd, session_id, tool_name, tool_input }` and can block
//! it.
//!
//! This adapter uses the exit-code channel: exit 2 blocks (the documented
//! Pre Tool Use behavior), exit 0 allows. The deny reason rides stderr, and a
//! warn rides stderr on exit 0 so it never blocks.
//!
//! # Own-lease recognition
//!
//! The payload carries `session_id`, but no variable exposing it to the
//! agent's own shell commands is documented, so own-lease recognition is not
//! available. Foreign-lease protection works fully.
//!
//! Reference: <https://kiro.dev/docs/hooks/> and
//! <https://kiro.dev/docs/hooks/types/>.

use crate::guard::{GuardAuditDraft, Verdict};
use crate::hook_common::{EvaluationRequest, evaluate_with_evidence};
use crate::lease::{Lease, PidChecker};
use serde::Deserialize;

const EXIT_BLOCK: i32 = 2;

/// What the caller (`main.rs`) should do: print `stdout_text` if present,
/// print `stderr_note` if present, and exit with `exit_code`.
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

#[derive(Debug, Deserialize)]
struct PreToolUseInput {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    tool_input: Option<ToolInput>,
}

#[derive(Debug, Deserialize)]
struct ToolInput {
    #[serde(default)]
    command: Option<String>,
}

/// Fail-open wrapper kept for parity with the other adapters' in-process
/// unit tests; `main.rs` calls [`handle_with_policy`].
#[allow(dead_code)]
pub fn handle(raw_input: &str, leases: &[Lease], checker: &dyn PidChecker) -> HookOutcome {
    handle_with_policy(raw_input, leases, checker, false)
}

/// Handles one `PreToolUse` invocation. The hook config is expected to be
/// scoped to the `shell` category, so any payload carrying a
/// `tool_input.command` is treated as a shell call.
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
                "portzilla hook kiro: could not parse hook input JSON, failing open (allow): {err}"
            ));
        }
    };

    let Some(command) = input.tool_input.and_then(|tool| tool.command) else {
        // Not a shell call (or no command): nothing for the kill-guard.
        return HookOutcome::allow_silent();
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
            audit: evaluation.evidence,
            ..HookOutcome::allow_with_note(format!("portzilla: {explanation}"))
        },
    }
}

/// The hook file printed by `portzilla init kiro`.
pub const CONFIG_SNIPPET: &str = r#"{
  "version": "v1",
  "hooks": [
    {
      "name": "portzilla kill-guard",
      "description": "Block kills of processes leased to another session",
      "trigger": "PreToolUse",
      "matcher": "shell",
      "action": { "type": "command", "command": "portzilla hook kiro" },
      "timeout": 10
    }
  ]
}"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lease::Lease;
    use crate::lease::test_support::{AlwaysAlive, AlwaysDead};

    fn lease(port: u16, pid: u32, tag: &str) -> Lease {
        Lease::new(port, pid, tag, None)
    }

    fn shell_input(command: &str) -> String {
        serde_json::json!({
            "hook_event_name": "PreToolUse",
            "cwd": "/tmp",
            "session_id": "abc123",
            "tool_name": "execute_bash",
            "tool_input": { "command": command }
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
        assert!(outcome.stderr_note.is_none());
    }

    #[test]
    fn allows_kill_of_a_dead_lease() {
        let leases = vec![lease(3000, 1234, "dev-server")];
        let outcome = handle(&shell_input("kill 1234"), &leases, &AlwaysDead);
        assert_eq!(outcome.exit_code, 0);
    }

    #[test]
    fn non_shell_tool_without_a_command_is_a_silent_no_op() {
        let input = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "read_file",
            "tool_input": { "path": "/tmp/x" }
        })
        .to_string();
        let outcome = handle(&input, &[], &AlwaysAlive);
        assert_eq!(outcome.exit_code, 0);
        assert!(outcome.stderr_note.is_none());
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
    fn config_snippet_is_a_v1_hook_file_on_the_shell_category() {
        assert!(CONFIG_SNIPPET.contains(r#""version": "v1""#));
        assert!(CONFIG_SNIPPET.contains(r#""trigger": "PreToolUse""#));
        assert!(CONFIG_SNIPPET.contains(r#""matcher": "shell""#));
        assert!(CONFIG_SNIPPET.contains(r#""command": "portzilla hook kiro""#));
    }
}
