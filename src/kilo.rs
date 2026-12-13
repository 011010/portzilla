//! Kilo Code adapter for the kill-guard.
//!
//! Kilo's plugin API is the OpenCode plugin API (the Kilo docs link to it as
//! upstream): in-process TS/JS modules that export `{ id, server }`, where
//! `server` returns hooks such as `tool.execute.before`, `tool.execute.after`
//! and `shell.env`. This adapter therefore has the same two halves as the
//! OpenCode one:
//!
//! 1. **The shim** (`portzilla init kilo` prints it) subscribes to
//!    `tool.execute.before`, translates `write`/`edit` and `bash` calls into
//!    Portzilla's shim protocol, shells out to `portzilla hook kilo`, and
//!    throws on deny. Warns are appended to the tool result by
//!    `tool.execute.after`.
//! 2. **This module** accepts that protocol. It reuses
//!    [`crate::opencode::handle_with_policy`] (the protocol is Portzilla's
//!    own, identical for both shims) and only rewrites the harness name in
//!    diagnostics.
//!
//! # Own-lease recognition
//!
//! `tool.execute.before` carries Kilo's `sessionID`, which the shim forwards,
//! so a lease claimed with `--session <that id>` is recognized as the
//! caller's own. Kilo's `shell.env` hook can inject variables into shell
//! commands, but no session id is documented as reaching that hook, so claims
//! cannot be tagged from the shell environment automatically.
//!
//! Reference: <https://kilo.ai/docs/automate/extending/plugins>.

pub use crate::opencode::HookOutcome;

/// The deny JSON for a portzilla-side failure under fail-closed mode.
pub fn fail_closed_response(reason: &str) -> String {
    crate::opencode::fail_closed_response(reason)
}

/// Handles one shim invocation. Delegates to the shared shim protocol and
/// renames the harness in diagnostics so the user sees `kilo`, not `opencode`.
pub fn handle_with_policy(
    raw_input: &str,
    leases: &[crate::lease::Lease],
    checker: &dyn crate::lease::PidChecker,
    fail_closed: bool,
) -> HookOutcome {
    let mut outcome = crate::opencode::handle_with_policy(raw_input, leases, checker, fail_closed);
    if let Some(note) = outcome.stderr_note.take() {
        outcome.stderr_note = Some(note.replace("portzilla hook opencode", "portzilla hook kilo"));
    }
    outcome
}

/// The full source of the Kilo plugin shim, printed by `portzilla init kilo`.
/// Save it as `.kilo/plugin/portzilla.ts` (project) or
/// `~/.config/kilo/plugin/portzilla.ts` (user).
pub const PLUGIN_SNIPPET: &str = r#"// portzilla guard for Kilo Code.
//
// Save as .kilo/plugin/portzilla.ts (project) or
// ~/.config/kilo/plugin/portzilla.ts (user). Requires `portzilla` on PATH.
//
// `tool.execute.before` can block a call by throwing; the reason reaches the
// model as a tool error. Warns are stashed under the call id and appended to
// the tool result by `tool.execute.after`, the only non-blocking channel.
import type { Plugin } from "@kilocode/plugin";

const server: Plugin = async ({ directory }) => {
  const CHECK_TIMEOUT_MS = 5000;
  const pendingWarnings = new Map<string, string>();

  const askPortzilla = async (payload: unknown) => {
    let proc;
    try {
      proc = Bun.spawn(["portzilla", "hook", "kilo"], {
        stdin: new TextEncoder().encode(JSON.stringify(payload)),
        stdout: "pipe",
        stderr: "ignore",
      });
    } catch (err) {
      console.error(`portzilla: could not spawn the guard, allowing (${err})`);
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
      console.error(`portzilla: guard returned no usable verdict, allowing (${err})`);
      return null;
    } finally {
      clearTimeout(timer);
    }
  };

  return {
    "tool.execute.before": async (input, output) => {
      if (input.tool === "write" || input.tool === "edit") {
        const file = output.args?.filePath ?? output.args?.path;
        if (typeof file !== "string" || file.trim() === "") return;

        const verdict = await askPortzilla({
          session_id: input.sessionID ?? null,
          file,
          cwd: directory ?? null,
          edit:
            input.tool === "write"
              ? { content: output.args?.content }
              : { old: output.args?.oldString, new: output.args?.newString },
        });
        if (verdict?.action === "deny") throw new Error(verdict.reason);
        if (verdict?.action === "warn") pendingWarnings.set(input.callID, verdict.reason);
        return;
      }

      if (input.tool === "bash") {
        const command = output.args?.command;
        if (typeof command !== "string" || command.trim() === "") return;

        const verdict = await askPortzilla({
          session_id: input.sessionID ?? null,
          command,
        });
        if (verdict?.action === "deny") throw new Error(verdict.reason);
        if (verdict?.action === "warn") pendingWarnings.set(input.callID, verdict.reason);
      }
    },

    "tool.execute.after": async (input, output) => {
      const reason = pendingWarnings.get(input.callID);
      if (reason === undefined) return;
      pendingWarnings.delete(input.callID);

      if (typeof output.output === "string") {
        output.output = `${output.output}\n\nportzilla: ${reason}`;
        return;
      }
      console.warn(`portzilla: ${reason}`);
    },
  };
};

export default { id: "portzilla", server };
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
        serde_json::json!({ "session_id": "abc123", "command": command }).to_string()
    }

    #[test]
    fn denies_kill_of_a_foreign_live_lease_through_the_shared_protocol() {
        let leases = vec![lease(3000, 1234, "dev-server")];
        let outcome = handle_with_policy(&shim_input("kill 1234"), &leases, &AlwaysAlive, false);
        let json: serde_json::Value = serde_json::from_str(&outcome.stdout_json).unwrap();
        assert_eq!(json["action"], "deny");
    }

    #[test]
    fn a_diagnostic_names_the_kilo_hook_not_opencode() {
        let outcome = handle_with_policy("{ not json", &[], &AlwaysAlive, false);
        let note = outcome.stderr_note.expect("fail-open leaves a note");
        assert!(note.contains("portzilla hook kilo"), "got: {note}");
        assert!(!note.contains("opencode"), "got: {note}");
    }

    #[test]
    fn plugin_snippet_is_a_kilo_plugin_guarding_calls() {
        assert!(PLUGIN_SNIPPET.contains(r#"export default { id: "portzilla", server }"#));
        assert!(PLUGIN_SNIPPET.contains(r#""tool.execute.before""#));
        assert!(PLUGIN_SNIPPET.contains(r#""tool.execute.after""#));
        assert!(PLUGIN_SNIPPET.contains(r#"["portzilla", "hook", "kilo"]"#));
        assert!(PLUGIN_SNIPPET.contains("throw new Error(verdict.reason)"));
        assert!(PLUGIN_SNIPPET.contains("pendingWarnings"));
        assert!(PLUGIN_SNIPPET.contains("CHECK_TIMEOUT_MS"));
    }
}
