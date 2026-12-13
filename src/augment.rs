//! Augment Code (Auggie) adapter for the kill-guard.
//!
//! Augment's `PreToolUse` payload is Claude Code-shaped except that the
//! session field is `conversation_id`, and its response supports either exit
//! code 2 or `hookSpecificOutput.permissionDecision: "deny"`. This adapter
//! renames `conversation_id` to `session_id`, normalizes the lowercase tool
//! names, and delegates to the shared Claude-dialect logic.
//!
//! # Own-lease recognition
//!
//! `AUGMENT_CONVERSATION_ID` is documented for the hook environment, but not
//! for the agent's own shell commands, so own-lease recognition is not
//! claimed. Foreign-lease protection works fully.
//!
//! Reference: <https://docs.augmentcode.com/cli/hooks>.

use crate::claude_code;
use crate::intent::IntentStore;
use crate::lease::{Lease, PidChecker};

fn normalize_tool_name(name: &str) -> &str {
    match name {
        "bash" => "Bash",
        "write" => "Write",
        "edit" => "Edit",
        other => other,
    }
}

/// Handles one `PreToolUse`/`PostToolUse` invocation from Augment.
pub fn handle_with_policy(
    raw_input: &str,
    leases: &[Lease],
    checker: &dyn PidChecker,
    intents: Option<&IntentStore>,
    fail_closed: bool,
) -> claude_code::HookOutcome {
    let normalized = match serde_json::from_str::<serde_json::Value>(raw_input) {
        Ok(mut value) => {
            if value.get("session_id").is_none() {
                if let Some(conversation) = value.get("conversation_id").cloned() {
                    value["session_id"] = conversation;
                }
            }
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
            Some(note.replace("portzilla hook claude-code", "portzilla hook augment"));
    }
    outcome
}

/// The `settings.json` fragment printed by `portzilla init augment`.
pub const CONFIG_SNIPPET: &str = r#"{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "bash",
        "hooks": [
          { "type": "command", "command": "portzilla hook augment" }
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
            "hook_event_name": "PreToolUse",
            "conversation_id": "conv-123",
            "cwd": "/tmp",
            "workspace_roots": ["/tmp"],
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
    }

    #[test]
    fn conversation_id_is_used_as_the_session_for_own_lease_recognition() {
        // A lease owned by conv-123 and a caller with the same conversation
        // id: the rename is what makes this allow instead of deny.
        let leases = vec![Lease::new(
            3000,
            1234,
            "dev-server",
            Some("conv-123".to_string()),
        )];
        let outcome =
            handle_with_policy(&bash_input("kill 1234"), &leases, &AlwaysAlive, None, false);
        assert!(outcome.stdout_json.is_none());
    }

    #[test]
    fn config_snippet_registers_pretooluse_on_the_bash_matcher() {
        assert!(CONFIG_SNIPPET.contains(r#""matcher": "bash""#));
        assert!(CONFIG_SNIPPET.contains(r#""command": "portzilla hook augment""#));
    }
}
