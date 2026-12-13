//! Crush (Charm) adapter for the kill-guard.
//!
//! Crush's hooks are documented as largely Claude Code-compatible: the same
//! payload field names (`session_id`, `cwd`, `hook_event_name`, `tool_name`,
//! `tool_input`), the same output forms, and the same exit codes (0 allow,
//! 2 block with stderr as the reason). Its shell tool is named `bash`
//! (lowercase; the docs' own matcher example is `^bash$`). This adapter
//! normalizes the tool names onto the casing [`crate::claude_code`] dispatches
//! on and delegates to it. Reusing the Claude Code adapter is faithful here
//! rather than an imposed schema, because Crush explicitly models its hooks on
//! that contract.
//!
//! # Own-lease recognition
//!
//! `CRUSH_SESSION_ID` reaches the hook process, but the shell tool Crush
//! spawns only documents generic agent markers (`CRUSH`, `AGENT`, `AI_AGENT`),
//! not the session id. Own-lease recognition is therefore not available;
//! foreign-lease protection works fully.
//!
//! # Stability
//!
//! Crush documents hooks as preliminary support. Built against
//! <https://github.com/charmbracelet/crush/blob/main/docs/integrations/hooks/index.md>.

use crate::claude_code;
use crate::intent::IntentStore;
use crate::lease::{Lease, PidChecker};

/// Maps Crush's lowercase tool names onto the Claude Code names the shared
/// adapter dispatches on. Unknown names are left untouched.
fn normalize_tool_name(name: &str) -> &str {
    match name {
        "bash" => "Bash",
        "write" => "Write",
        "edit" => "Edit",
        other => other,
    }
}

/// Handles one `PreToolUse`/`PostToolUse` invocation from Crush.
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
            Some(note.replace("portzilla hook claude-code", "portzilla hook crush"));
    }
    outcome
}

/// The `crush.json` fragment printed by `portzilla init crush`. Crush also
/// accepts the same hooks in `crushrc` or the global `~/.config/crush/crushrc`.
pub const CONFIG_SNIPPET: &str = r#"{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "^bash$",
        "command": "portzilla hook crush",
        "name": "portzilla",
        "timeout": 10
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
            "cwd": "/tmp",
            "hook_event_name": "PreToolUse",
            "tool_name": "bash",
            "tool_input": { "command": command },
            "tool_use_id": "call_01"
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
    fn normalize_tool_name_maps_crush_names() {
        assert_eq!(normalize_tool_name("bash"), "Bash");
        assert_eq!(normalize_tool_name("write"), "Write");
        assert_eq!(normalize_tool_name("edit"), "Edit");
        assert_eq!(normalize_tool_name("Bash"), "Bash");
        assert_eq!(normalize_tool_name("read"), "read");
    }

    #[test]
    fn a_diagnostic_names_the_crush_hook_not_the_shared_adapter() {
        let outcome = handle_with_policy("{ not json", &[], &AlwaysAlive, None, false);
        let note = outcome.stderr_note.expect("fail-open leaves a note");
        assert!(note.contains("portzilla hook crush"), "got: {note}");
    }

    #[test]
    fn config_snippet_registers_pretooluse_on_the_bash_matcher() {
        assert!(CONFIG_SNIPPET.contains(r#""PreToolUse""#));
        assert!(CONFIG_SNIPPET.contains(r#""matcher": "^bash$""#));
        assert!(CONFIG_SNIPPET.contains(r#""command": "portzilla hook crush""#));
        assert!(CONFIG_SNIPPET.contains(r#""timeout": 10"#));
    }
}
