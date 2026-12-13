//! Qwen Code adapter for the kill-guard.
//!
//! Qwen Code's hook payload and JSON response are Claude Code-shaped
//! (`session_id`, `cwd`, `tool_name`, `tool_input`, `hookSpecificOutput.permissionDecision`)
//! but its shell tool is named `run_shell_command`, the Gemini CLI name. This
//! adapter normalizes that name (and the lowercase file-tool names) onto the
//! casing [`crate::claude_code`] dispatches on and delegates to it. Reusing the
//! Claude Code adapter is faithful here: the wire contract is the same, only
//! the tool names differ.
//!
//! # Own-lease recognition
//!
//! The session id reaches the hook payload, but Qwen's docs do not document a
//! variable exposing it to the agent's own shell commands, so own-lease
//! recognition is not available yet. Foreign-lease protection works fully.
//!
//! # Stability
//!
//! Built against the hooks reference at
//! <https://qwenlm.github.io/qwen-code-docs/en/users/features/hooks/>.

use crate::claude_code;
use crate::intent::IntentStore;
use crate::lease::{Lease, PidChecker};

/// Maps Qwen Code's tool names onto the Claude Code names the shared adapter
/// dispatches on. Unknown names are left untouched.
fn normalize_tool_name(name: &str) -> &str {
    match name {
        "run_shell_command" => "Bash",
        "bash" => "Bash",
        "write" | "write_file" => "Write",
        "edit" | "replace" => "Edit",
        other => other,
    }
}

/// Handles one `PreToolUse`/`PostToolUse` invocation from Qwen Code.
///
/// The payload is parsed just enough to rewrite `tool_name`; event dispatch,
/// kill guard, file intents and response shape are the Claude Code adapter's.
/// A payload that is not valid JSON is passed through unchanged so the shared
/// adapter reports it with the same fail-open/fail-closed policy.
pub fn handle_with_policy(
    raw_input: &str,
    leases: &[Lease],
    checker: &dyn PidChecker,
    intents: Option<&IntentStore>,
    fail_closed: bool,
) -> claude_code::HookOutcome {
    let normalized = match serde_json::from_str::<serde_json::Value>(raw_input) {
        Ok(mut value) => {
            if let Some(tool) = value.get("tool_name").and_then(|tool| tool.as_str()) {
                let mapped = normalize_tool_name(tool);
                if mapped != tool {
                    value["tool_name"] = serde_json::Value::String(mapped.to_string());
                }
            }
            value.to_string()
        }
        Err(_) => raw_input.to_string(),
    };

    let mut outcome =
        claude_code::handle_with_policy(&normalized, leases, checker, intents, fail_closed);
    if let Some(note) = outcome.stderr_note.take() {
        outcome.stderr_note =
            Some(note.replace("portzilla hook claude-code", "portzilla hook qwen"));
    }
    outcome
}

/// The `settings.json` fragment printed by `portzilla init qwen`, registering
/// the hook on `PreToolUse` and `PostToolUse` scoped to the shell and file
/// tools.
pub const SETTINGS_SNIPPET: &str = r#"{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "run_shell_command|write_file|replace",
        "hooks": [
          { "type": "command", "command": "portzilla hook qwen" }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "write_file|replace",
        "hooks": [
          { "type": "command", "command": "portzilla hook qwen" }
        ]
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

    fn shell_input(command: &str) -> String {
        serde_json::json!({
            "session_id": "abc123",
            "cwd": "/tmp",
            "hook_event_name": "PreToolUse",
            "tool_name": "run_shell_command",
            "tool_input": { "command": command },
            "tool_use_id": "call_01"
        })
        .to_string()
    }

    #[test]
    fn run_shell_command_is_normalized_and_denied_on_a_foreign_live_lease() {
        let leases = vec![lease(3000, 1234, "dev-server")];
        let outcome = handle_with_policy(
            &shell_input("kill 1234"),
            &leases,
            &AlwaysAlive,
            None,
            false,
        );

        let json: serde_json::Value =
            serde_json::from_str(outcome.stdout_json.as_deref().unwrap()).unwrap();
        assert_eq!(json["hookSpecificOutput"]["permissionDecision"], "deny");
        assert!(
            json["hookSpecificOutput"]["permissionDecisionReason"]
                .as_str()
                .unwrap()
                .contains("dev-server")
        );
    }

    #[test]
    fn run_shell_command_with_no_lease_is_allowed_silently() {
        let leases: Vec<Lease> = vec![];
        let outcome = handle_with_policy(
            &shell_input("kill 9999"),
            &leases,
            &AlwaysAlive,
            None,
            false,
        );

        assert!(outcome.stdout_json.is_none());
        assert!(outcome.stderr_note.is_none());
    }

    #[test]
    fn normalize_tool_name_covers_qwen_and_lowercase_names() {
        assert_eq!(normalize_tool_name("run_shell_command"), "Bash");
        assert_eq!(normalize_tool_name("bash"), "Bash");
        assert_eq!(normalize_tool_name("write_file"), "Write");
        assert_eq!(normalize_tool_name("replace"), "Edit");
        assert_eq!(normalize_tool_name("Bash"), "Bash");
        assert_eq!(normalize_tool_name("read_file"), "read_file");
    }

    #[test]
    fn a_diagnostic_names_the_qwen_hook_not_the_shared_adapter() {
        let outcome = handle_with_policy("{ not json", &[], &AlwaysAlive, None, false);
        let note = outcome.stderr_note.expect("fail-open leaves a note");
        assert!(note.contains("portzilla hook qwen"), "got: {note}");
    }

    #[test]
    fn settings_snippet_registers_both_events_on_qwen_tool_names() {
        assert!(SETTINGS_SNIPPET.contains(r#""matcher": "run_shell_command|write_file|replace""#));
        assert!(SETTINGS_SNIPPET.contains(r#""command": "portzilla hook qwen""#));
        assert!(SETTINGS_SNIPPET.contains(r#""PreToolUse""#));
        assert!(SETTINGS_SNIPPET.contains(r#""PostToolUse""#));
    }
}
