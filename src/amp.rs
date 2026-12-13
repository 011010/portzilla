//! Amp adapter for the kill-guard.
//!
//! Amp plugins are in-process TypeScript modules loaded with Bun from
//! `.amp/plugins/` (project) or `~/.config/amp/plugins/` (system). A plugin
//! subscribes to `tool.call` and can reject the call before it runs:
//!
//! - `{ action: 'allow' }` lets it run.
//! - `{ action: 'reject-and-continue', message }` blocks it and shows the
//!   message.
//! - `{ action: 'modify' }` / `{ action: 'synthesize' }` / `{ action: 'error' }`
//!   cover the other documented outcomes.
//!
//! This adapter has two halves, like Pi's: the shim ([`PLUGIN_SNIPPET`])
//! translates `tool.call` into Portzilla's verdict protocol, and this module
//! answers `portzilla hook amp`. The verdict protocol is Portzilla's own and
//! identical to Pi's, so [`crate::pi::handle_with_policy`] is reused.
//!
//! # Own-lease recognition
//!
//! The shim can read the thread id (`event.thread.id`), but no environment
//! variable exposes it to the shell commands Amp's tools run, so claims cannot
//! be tagged automatically. Own-lease recognition is not available; the shim
//! still forwards the thread id so a manually-tagged claim matches.
//!
//! Reference: <https://ampcode.com/docs/plugin-api>.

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
        outcome.stderr_note = Some(note.replace("portzilla hook pi", "portzilla hook amp"));
    }
    outcome
}

/// The full source of the Amp plugin shim, printed by `portzilla init amp`.
pub const PLUGIN_SNIPPET: &str = r#"// portzilla guard for Amp.
//
// Save as .amp/plugins/portzilla.ts (project) or
// ~/.config/amp/plugins/portzilla.ts (system). Requires `portzilla` on PATH.
//
// `tool.call` can reject a tool before it runs. A deny returns
// `reject-and-continue` with the reason; a warn is surfaced as a notification
// and never blocks.
import type { PluginAPI } from "@ampcode/plugin";

export default function (amp: PluginAPI) {
  const CHECK_TIMEOUT_MS = 5000;

  const askPortzilla = async (payload: unknown) => {
    let proc;
    try {
      proc = Bun.spawn(["portzilla", "hook", "amp"], {
        stdin: new TextEncoder().encode(JSON.stringify(payload)),
        stdout: "pipe",
        stderr: "ignore",
      });
    } catch (err) {
      amp.logger.log(`portzilla: could not spawn the guard, allowing (${err})`);
      return null;
    }

    const timer = setTimeout(() => {
      try {
        proc.kill();
      } catch {
        // Already exited.
      }
    }, CHECK_TIMEOUT_MS);

    try {
      const text = await new Response(proc.stdout).text();
      const exitCode = await proc.exited;
      if (exitCode !== 0) return null;
      return JSON.parse(text);
    } catch (err) {
      amp.logger.log(`portzilla: guard returned no usable verdict, allowing (${err})`);
      return null;
    } finally {
      clearTimeout(timer);
    }
  };

  amp.on("tool.call", async (event, ctx) => {
    const shell = amp.helpers.shellCommandFromToolCall(event);
    const command = shell?.command;
    if (typeof command !== "string" || command.trim() === "") return;

    const verdict = await askPortzilla({
      session_id: event.thread?.id ?? null,
      command,
    });

    if (verdict?.action === "deny") {
      return { action: "reject-and-continue", message: verdict.reason };
    }
    if (verdict?.action === "warn") {
      await ctx.ui.notify(`portzilla: ${verdict.reason}`);
    }
    return { action: "allow" };
  });
}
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
        serde_json::json!({ "session_id": "T-thread", "command": command }).to_string()
    }

    #[test]
    fn denies_kill_of_a_foreign_live_lease_through_the_shared_protocol() {
        let leases = vec![lease(3000, 1234, "dev-server")];
        let outcome = handle_with_policy(&shim_input("kill 1234"), &leases, &AlwaysAlive, false);
        let json: serde_json::Value = serde_json::from_str(&outcome.stdout_json).unwrap();
        assert_eq!(json["action"], "deny");
    }

    #[test]
    fn a_diagnostic_names_the_amp_hook_not_pi() {
        let outcome = handle_with_policy("{ not json", &[], &AlwaysAlive, false);
        let note = outcome.stderr_note.expect("fail-open leaves a note");
        assert!(note.contains("portzilla hook amp"), "got: {note}");
        assert!(!note.contains("hook pi"), "got: {note}");
    }

    #[test]
    fn plugin_snippet_is_an_amp_plugin_rejecting_tool_calls() {
        assert!(PLUGIN_SNIPPET.contains(r#"amp.on("tool.call""#));
        assert!(PLUGIN_SNIPPET.contains(r#"["portzilla", "hook", "amp"]"#));
        assert!(PLUGIN_SNIPPET.contains("shellCommandFromToolCall"));
        assert!(PLUGIN_SNIPPET.contains(r#"action: "reject-and-continue""#));
        assert!(PLUGIN_SNIPPET.contains("event.thread?.id"));
        assert!(PLUGIN_SNIPPET.contains("CHECK_TIMEOUT_MS"));
    }
}
