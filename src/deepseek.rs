//! DeepSeek Harness (`dsh`) adapter for the kill-guard.
//!
//! DeepSeek Harness does not have a hook dialect of its own that Portzilla
//! needs to model: its official compatibility bridge
//! (`@deepseek-ai/dsh-hooks-claude-code`) loads a Claude Code `hooks.json` and
//! maps it onto Cordis extension points. The payload and the JSON response are
//! therefore Claude Code's, with one documented difference the bridge does
//! not smooth over: DeepSeek tool names are lowercase (`bash`, `write`,
//! `edit`), and the Claude-dialect matcher is case-sensitive.
//!
//! This adapter is that normalization layer and nothing else: it rewrites the
//! known tool names into the casing [`crate::claude_code`] already handles and
//! delegates to it. Reusing the Claude Code adapter is faithful here rather
//! than an imposed schema, because DeepSeek's bridge is explicitly the Claude
//! Code contract.
//!
//! # Own-lease recognition
//!
//! DeepSeek exposes `DSH_SESSION_ID` to the shell commands of the agent's own
//! sessions, and the hook payload carries `session_id`, so a claim made as
//! `portzilla claim <port> --session "$DSH_SESSION_ID"` resolves end to end.
//!
//! # Stability
//!
//! DeepSeek Harness is in developer preview with announced breaking changes,
//! and the hooks bridge is experimental. This adapter is built against the
//! currently documented contract.

use crate::claude_code;
use crate::intent::IntentStore;
use crate::lease::{Lease, PidChecker};

/// Maps DeepSeek's lowercase tool names onto the Claude Code names the shared
/// adapter dispatches on. Unknown names are left untouched: they are not
/// Portzilla's business either way.
fn normalize_tool_name(name: &str) -> &str {
    match name {
        "bash" => "Bash",
        "write" => "Write",
        "edit" => "Edit",
        other => other,
    }
}

/// Handles one `PreToolUse`/`PostToolUse` invocation from the DeepSeek bridge.
///
/// The payload is parsed just enough to rewrite `tool_name`; everything else
/// (event dispatch, kill guard, file intents, response shape) is the Claude
/// Code adapter's. A payload that is not valid JSON is passed through
/// unchanged so the shared adapter reports it with the same fail-open or
/// fail-closed policy as any other malformed input.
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
    // The shared adapter names its own harness in diagnostics; the user ran
    // the DeepSeek hook, so say so.
    if let Some(note) = outcome.stderr_note.take() {
        outcome.stderr_note =
            Some(note.replace("portzilla hook claude-code", "portzilla hook deepseek"));
    }
    outcome
}

/// The `hooks.json` fragment printed by `portzilla init deepseek`, in the
/// Claude Code dialect the official bridge reads. Tool names are lowercase,
/// matching what the DeepSeek bridge emits.
pub const HOOKS_SNIPPET: &str = r#"{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "bash|write|edit",
        "hooks": [
          { "type": "command", "command": "portzilla hook deepseek" }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "write|edit",
        "hooks": [
          { "type": "command", "command": "portzilla hook deepseek" }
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

    fn bash_input(command: &str) -> String {
        serde_json::json!({
            "session_id": "abc123",
            "hook_event_name": "PreToolUse",
            "tool_name": "bash",
            "tool_input": { "command": command }
        })
        .to_string()
    }

    #[test]
    fn lowercase_bash_is_normalized_and_denied_on_a_foreign_live_lease() {
        let leases = vec![lease(3000, 1234, "dev-server")];
        let outcome =
            handle_with_policy(&bash_input("kill 1234"), &leases, &AlwaysAlive, None, false);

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
    fn lowercase_bash_with_no_lease_is_allowed_silently() {
        let leases: Vec<Lease> = vec![];
        let outcome =
            handle_with_policy(&bash_input("kill 9999"), &leases, &AlwaysAlive, None, false);

        assert!(outcome.stdout_json.is_none());
        assert!(outcome.stderr_note.is_none());
    }

    #[test]
    fn normalize_tool_name_is_case_specific_as_documented() {
        assert_eq!(normalize_tool_name("bash"), "Bash");
        assert_eq!(normalize_tool_name("write"), "Write");
        assert_eq!(normalize_tool_name("edit"), "Edit");
        assert_eq!(normalize_tool_name("Bash"), "Bash");
        assert_eq!(normalize_tool_name("read"), "read");
    }

    #[test]
    fn a_diagnostic_names_the_deepseek_hook_not_the_shared_adapter() {
        let outcome = handle_with_policy("{ not json", &[], &AlwaysAlive, None, false);
        let note = outcome.stderr_note.expect("fail-open leaves a note");
        assert!(note.contains("portzilla hook deepseek"), "got: {note}");
    }

    #[test]
    fn hooks_snippet_uses_lowercase_matchers_and_the_deepseek_hook() {
        assert!(HOOKS_SNIPPET.contains(r#""matcher": "bash|write|edit""#));
        assert!(HOOKS_SNIPPET.contains(r#""matcher": "write|edit""#));
        assert!(HOOKS_SNIPPET.contains(r#""command": "portzilla hook deepseek""#));
        assert!(HOOKS_SNIPPET.contains(r#""PreToolUse""#));
        assert!(HOOKS_SNIPPET.contains(r#""PostToolUse""#));
    }
}
