//! Cline adapter for the kill-guard.
//!
//! Cline plugins are `AgentPlugin` objects (from `@cline/sdk`) loaded from
//! `pluginPaths` or installed with `cline plugin install`. Their `beforeTool`
//! hook runs before a tool and can return:
//!
//! - `{ skip: true, reason }` to block the call (the reason goes back to the
//!   model),
//! - `{ input }` to replace the tool input,
//! - `{ policy: { autoApprove: false } }` to require approval,
//! - `{ appendContext }` to add model-visible text.
//!
//! Plugin hooks have a **3 second timeout**, so the shim's subprocess budget
//! is 2.5 seconds. This adapter answers `portzilla hook cline`; the verdict
//! protocol is Portzilla's own and identical to Pi's, so
//! [`crate::pi::handle_with_policy`] is reused.
//!
//! # Own-lease recognition
//!
//! The plugin gets the session id (`ctx.session.sessionId` in setup, and the
//! conversation id in hook snapshots), but no variable exposes it to the
//! agent's own shell commands, so claims cannot be tagged automatically. The
//! shim forwards the session id so a manually-tagged claim matches.
//!
//! Reference: <https://docs.cline.bot/sdk/plugins>.

pub use crate::pi::HookOutcome;

/// The deny JSON for a portzilla-side failure under fail-closed mode.
pub fn fail_closed_response(reason: &str) -> String {
    crate::pi::fail_closed_response(reason)
}

/// Handles one shim invocation. Delegates to the shared verdict protocol and
/// renames the harness in diagnostics.
pub fn handle_with_policy(
    raw_input: &str,
    leases: &[crate::lease::Lease],
    checker: &dyn crate::lease::PidChecker,
    fail_closed: bool,
) -> HookOutcome {
    let mut outcome = crate::pi::handle_with_policy(raw_input, leases, checker, fail_closed);
    if let Some(note) = outcome.stderr_note.take() {
        outcome.stderr_note = Some(note.replace("portzilla hook pi", "portzilla hook cline"));
    }
    outcome
}

/// The full source of the Cline plugin shim, printed by `portzilla init
/// cline`. Register the file through `pluginPaths` in the session config or
/// install it with the Cline CLI.
pub const PLUGIN_SNIPPET: &str = r#"// portzilla guard for Cline.
//
// Save as .cline/plugins/portzilla.ts (or any path) and reference it from
// the session config's `pluginPaths`, e.g.:
//   config: { pluginPaths: ["/absolute/path/to/portzilla.ts"] }
// Requires `portzilla` on PATH.
//
// `beforeTool` runs before a tool and can return `{ skip: true, reason }` to
// block it; the reason goes back to the model. Cline gives each hook call a
// 3 second budget, so the subprocess timeout here is 2500 ms.
import { spawnSync } from "node:child_process";
import { type AgentPlugin } from "@cline/sdk";

let sessionId: string | undefined;

const portzilla: AgentPlugin = {
  name: "portzilla",
  manifest: { capabilities: ["hooks"] },

  setup(_api, ctx) {
    sessionId = ctx.session?.sessionId;
  },

  hooks: {
    beforeTool(context) {
      const tool = String(context.tool ?? context.toolCall?.name ?? "");
      if (!/^(bash|shell|execute_command|run_command|terminal)$/i.test(tool)) return;

      const command = context.input?.command ?? context.input?.commandLine;
      if (typeof command !== "string" || command.trim() === "") return;

      const payload = JSON.stringify({
        session_id:
          sessionId ??
          context.snapshot?.conversationId ??
          context.snapshot?.sessionId ??
          null,
        command,
      });

      // Any portzilla-side problem allows the call: a guard that breaks the
      // session is worse than no guard.
      const proc = spawnSync("portzilla", ["hook", "cline"], {
        input: payload,
        encoding: "utf8",
        timeout: 2500,
      });
      if (proc.error || proc.status !== 0) return;

      let verdict;
      try {
        verdict = JSON.parse(proc.stdout);
      } catch {
        return;
      }
      if (verdict?.action === "deny") return { skip: true, reason: verdict.reason };
      if (verdict?.action === "warn") return { appendContext: `portzilla: ${verdict.reason}` };
    },
  },
};

export default portzilla;
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lease::Lease;
    use crate::lease::test_support::AlwaysAlive;

    fn lease(port: u16, pid: u32, tag: &str) -> Lease {
        Lease::new(port, pid, tag, None)
    }

    fn shim_input(command: &str) -> String {
        serde_json::json!({ "session_id": "ses-1", "command": command }).to_string()
    }

    #[test]
    fn denies_kill_of_a_foreign_live_lease_through_the_shared_protocol() {
        let leases = vec![lease(3000, 1234, "dev-server")];
        let outcome = handle_with_policy(&shim_input("kill 1234"), &leases, &AlwaysAlive, false);
        let json: serde_json::Value = serde_json::from_str(&outcome.stdout_json).unwrap();
        assert_eq!(json["action"], "deny");
    }

    #[test]
    fn a_diagnostic_names_the_cline_hook_not_pi() {
        let outcome = handle_with_policy("{ not json", &[], &AlwaysAlive, false);
        let note = outcome.stderr_note.expect("fail-open leaves a note");
        assert!(note.contains("portzilla hook cline"), "got: {note}");
        assert!(!note.contains("hook pi"), "got: {note}");
    }

    #[test]
    fn plugin_snippet_is_a_cline_agent_plugin() {
        assert!(PLUGIN_SNIPPET.contains("const portzilla: AgentPlugin"));
        assert!(PLUGIN_SNIPPET.contains("hooks: {"));
        assert!(PLUGIN_SNIPPET.contains("beforeTool(context)"));
        assert!(PLUGIN_SNIPPET.contains(r#"["hook", "cline"]"#));
        assert!(PLUGIN_SNIPPET.contains("return { skip: true, reason: verdict.reason }"));
        assert!(PLUGIN_SNIPPET.contains("timeout: 2500"));
    }
}
