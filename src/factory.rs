//! Factory Droid adapter for the kill-guard.
//!
//! Factory Droid's `PreToolUse` payload is Claude Code-shaped (`session_id`,
//! `cwd`, `hook_event_name`, `tool_name`, `tool_input`) and its JSON response
//! supports the same `hookSpecificOutput.permissionDecision` shape, so this
//! adapter only normalizes Droid's tool names onto the casing
//! [`crate::claude_code`] dispatches on and delegates to it.
//!
//! The shell tool is matched as `Execute` in Droid's own configuration; this
//! adapter maps it (and the lowercase variants) to Claude Code's `Bash`.
//!
//! # Own-lease recognition
//!
//! The session id reaches the hook payload, but no variable exposing it to the
//! agent's own shell commands is documented, so own-lease recognition is not
//! available. Foreign-lease protection works fully.
//!
//! Reference: <https://docs.factory.com/harness/hooks>.

use crate::claude_code;
use crate::intent::IntentStore;
use crate::lease::{Lease, PidChecker};

/// Maps Droid's tool names onto the Claude Code names the shared adapter
/// dispatches on. Unknown names are left untouched.
fn normalize_tool_name(name: &str) -> &str {
    match name {
        "Execute" | "execute" | "bash" => "Bash",
        "write" => "Write",
        "edit" | "apply_patch" => "Edit",
        other => other,
    }
}

/// Handles one `PreToolUse`/`PostToolUse` invocation from Factory Droid.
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
            Some(note.replace("portzilla hook claude-code", "portzilla hook factory"));
    }
    outcome
}

/// The `hooks.json` fragment printed by `portzilla init factory`.
pub const CONFIG_SNIPPET: &str = r#"{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Execute",
        "hooks": [
          { "type": "command", "command": "portzilla hook factory" }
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

    fn execute_input(command: &str) -> String {
        serde_json::json!({
            "session_id": "abc123",
            "transcript_path": "",
            "cwd": "/tmp",
            "permission_mode": "default",
            "hook_event_name": "PreToolUse",
            "tool_name": "Execute",
            "tool_input": { "command": command }
        })
        .to_string()
    }

    #[test]
    fn execute_is_normalized_and_denied_on_a_foreign_live_lease() {
        let leases = vec![lease(3000, 1234, "dev-server")];
        let outcome = handle_with_policy(
            &execute_input("kill 1234"),
            &leases,
            &AlwaysAlive,
            None,
            false,
        );

        let json: serde_json::Value =
            serde_json::from_str(outcome.stdout_json.as_deref().unwrap()).unwrap();
        assert_eq!(json["hookSpecificOutput"]["permissionDecision"], "deny");
    }

    #[test]
    fn execute_with_no_lease_is_allowed_silently() {
        let leases: Vec<Lease> = vec![];
        let outcome = handle_with_policy(
            &execute_input("kill 9999"),
            &leases,
            &AlwaysAlive,
            None,
            false,
        );
        assert!(outcome.stdout_json.is_none());
        assert!(outcome.stderr_note.is_none());
    }

    #[test]
    fn normalize_tool_name_maps_droid_names() {
        assert_eq!(normalize_tool_name("Execute"), "Bash");
        assert_eq!(normalize_tool_name("execute"), "Bash");
        assert_eq!(normalize_tool_name("apply_patch"), "Edit");
        assert_eq!(normalize_tool_name("Bash"), "Bash");
        assert_eq!(normalize_tool_name("Read"), "Read");
    }

    #[test]
    fn config_snippet_registers_pretooluse_on_the_execute_matcher() {
        assert!(CONFIG_SNIPPET.contains(r#""matcher": "Execute""#));
        assert!(CONFIG_SNIPPET.contains(r#""command": "portzilla hook factory""#));
    }
}
