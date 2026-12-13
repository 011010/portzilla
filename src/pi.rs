//! Pi adapter for the kill-guard.
//!
//! Pi's extensibility model is in-process TypeScript/JavaScript extensions,
//! not external hook processes, so this adapter has two halves like the
//! OpenCode one:
//!
//! 1. **The shim** — a small TS extension (`portzilla init pi` prints its
//!    full source) that subscribes to `tool_call`, forwards `bash`/`powershell`
//!    commands to `portzilla hook pi`, and returns `{ block: true, reason }`
//!    on a deny. See [`PLUGIN_SNIPPET`].
//! 2. **This module** — the binary-side verdict protocol the shim calls:
//!    stdin JSON `{ "session_id": ..., "command": ... }`, stdout JSON
//!    `{ "action": "allow" | "deny" | "warn", "reason": ... }`, always exit 0
//!    (the shim reads the verdict from stdout, so exit codes mean nothing).
//!
//! # Own-lease recognition
//!
//! Pi exposes `PI_SESSION_ID` to the commands its bash/powershell tools run,
//! and the shim forwards the session id it gets from `ctx.sessionManager`.
//! A lease claimed with `--session "$PI_SESSION_ID"` is therefore recognized
//! as the caller's own end to end.
//!
//! # Warnings are non-blocking
//!
//! `tool_call` has no documented non-blocking, model-visible return field, so
//! a warn is allowed through and surfaced to the user (`ctx.ui.notify` when
//! available, stderr otherwise). It never blocks.
//!
//! # Fail-open, concretely
//!
//! This module prints `{"action":"allow"}` and exit 0 on every portzilla-side
//! failure (unparseable JSON, missing command, unreadable store, panic), with
//! a diagnostic on stderr. The shim also fails open on any spawn/parse/timeout
//! problem, so a portzilla problem can never block a Pi tool call.
//!
//! # Fail-closed mode (opt-in)
//!
//! When `PORTZILLA_FAIL_CLOSED=1` is set, every portzilla-side failure flips
//! from allow to `{"action":"deny","reason":...}`; the shim's block path then
//! stops the tool call exactly as a real deny would.

use crate::guard::{GuardAuditDraft, Verdict};
use crate::hook_common::{EvaluationRequest, evaluate_with_evidence};
use crate::lease::{Lease, PidChecker};
use serde::{Deserialize, Serialize};

/// What the caller (`main.rs`) should do with the result of handling one
/// hook invocation: print `stdout_json` to stdout (ALWAYS present — the shim
/// parses the verdict from stdout, so silence must never mean anything), and
/// print `stderr_note` to stderr if present. Exit code is always 0.
pub struct HookOutcome {
    pub stdout_json: String,
    pub stderr_note: Option<String>,
    pub(crate) audit: Option<GuardAuditDraft>,
}

/// Builds the verdict JSON for a given action.
fn verdict_json(action: &'static str, reason: Option<String>) -> String {
    let response = VerdictResponse { action, reason };
    serde_json::to_string(&response).expect("VerdictResponse always serializes")
}

/// Builds the deny JSON for a portzilla-side failure under fail-closed
/// mode. Kept here so the adapter owns the exact byte shape the shim parses.
pub fn fail_closed_response(reason: &str) -> String {
    verdict_json("deny", Some(reason.to_string()))
}

/// Builds the outcome for a portzilla-side failure: deny under fail-closed,
/// otherwise allow with a diagnostic on stderr.
fn failure_outcome(fail_closed: bool, message: &str) -> HookOutcome {
    if fail_closed {
        return HookOutcome {
            stdout_json: fail_closed_response(message),
            stderr_note: None,
            audit: None,
        };
    }
    HookOutcome {
        stdout_json: verdict_json("allow", None),
        stderr_note: Some(format!(
            "portzilla hook pi: {message}, failing open (allow)"
        )),
        audit: None,
    }
}

/// The subset of the shim's stdin JSON this adapter reads. The shim owns the
/// translation from Pi's `tool_call` event, so this contract is portzilla's
/// own and minimal by design.
#[derive(Debug, Deserialize)]
struct PiInput {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    command: Option<String>,
}

/// Output JSON shape: a flat `action` verdict plus an optional `reason`.
/// The shim recognizes `deny` (block) and `warn` (notify); anything else is
/// treated as allow.
#[derive(Debug, Serialize, PartialEq)]
struct VerdictResponse {
    action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

/// Fail-open wrapper kept for parity with the other adapters' in-process
/// unit tests; `main.rs` calls [`handle_with_policy`] so it can pass the
/// `PORTZILLA_FAIL_CLOSED` policy.
#[allow(dead_code)]
pub fn handle(raw_input: &str, leases: &[Lease], checker: &dyn PidChecker) -> HookOutcome {
    handle_with_policy(raw_input, leases, checker, false)
}

/// Handles one shim invocation: parses `raw_input` and runs the command
/// through `hook_common::evaluate`, which delegates to the guard core.
///
/// `self_pid` is always `None`: `tool_call` fires before the command runs, so
/// there is no process yet whose PID this adapter could pass. Ownership
/// resolves through `self_session`, taken from the shim's `session_id`.
pub fn handle_with_policy(
    raw_input: &str,
    leases: &[Lease],
    checker: &dyn PidChecker,
    fail_closed: bool,
) -> HookOutcome {
    let input: PiInput = match serde_json::from_str(raw_input) {
        Ok(input) => input,
        Err(err) => {
            return failure_outcome(
                fail_closed,
                &format!("could not parse hook input JSON: {err}"),
            );
        }
    };

    let Some(command) = input.command else {
        return failure_outcome(fail_closed, "hook input had no command");
    };

    let evaluation = evaluate_with_evidence(EvaluationRequest {
        command: &command,
        session: input.session_id.as_deref(),
        leases,
        checker,
    });
    match evaluation.verdict {
        Verdict::Allow => HookOutcome {
            stdout_json: verdict_json("allow", None),
            stderr_note: None,
            audit: evaluation.evidence,
        },
        Verdict::Deny { explanation, .. } => HookOutcome {
            stdout_json: verdict_json("deny", Some(explanation)),
            stderr_note: None,
            audit: evaluation.evidence,
        },
        Verdict::Warn { explanation } => HookOutcome {
            stdout_json: verdict_json("warn", Some(explanation)),
            stderr_note: None,
            audit: evaluation.evidence,
        },
    }
}

/// The full source of the Pi extension shim, printed by `portzilla init pi`.
/// Save it as `.pi/extensions/portzilla.ts` (project, loaded after project
/// trust) or `~/.pi/agent/extensions/portzilla.ts` (user). Pi loads
/// extensions in-process; this one subscribes to `tool_call`, shells out to
/// `portzilla hook pi`, and blocks the call on a deny.
pub const PLUGIN_SNIPPET: &str = r#"// portzilla guard for Pi.
//
// Save as .pi/extensions/portzilla.ts (project) or
// ~/.pi/agent/extensions/portzilla.ts (user). Requires `portzilla` on PATH.
//
// `tool_call` fires before the tool runs and can block it by returning
// { block: true, reason }. A deny reason is shown to the model as the tool
// error; a warn has no documented model-visible channel, so it is surfaced to
// the user only.
import { spawnSync } from "node:child_process";

export default function (pi: ExtensionAPI) {
  pi.on("tool_call", async (event, ctx) => {
    const tool = String(event.toolName ?? "");
    if (tool !== "bash" && tool !== "powershell") return;

    const command = event.input?.command;
    if (typeof command !== "string" || command.trim() === "") return;

    const payload = JSON.stringify({
      session_id: ctx.sessionManager?.getSessionId?.() ?? null,
      command,
    });

    // Any portzilla-side problem (missing binary, timeout, bad JSON) allows
    // the call: a guard that breaks the session is worse than no guard.
    const proc = spawnSync("portzilla", ["hook", "pi"], {
      input: payload,
      encoding: "utf8",
      timeout: 5000,
    });
    if (proc.error || proc.status !== 0) {
      console.error(`portzilla: guard unavailable, allowing (${proc.error ?? proc.status})`);
      return;
    }

    let verdict;
    try {
      verdict = JSON.parse(proc.stdout);
    } catch {
      return;
    }
    if (verdict?.action === "deny") return { block: true, reason: verdict.reason };
    if (verdict?.action === "warn") {
      const note = `portzilla: ${verdict.reason}`;
      if (ctx.ui?.notify) ctx.ui.notify(note); else console.warn(note);
    }
  });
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

    fn shim_input(command: &str) -> String {
        shim_input_with_session(command, "abc123")
    }

    fn shim_input_with_session(command: &str, session_id: &str) -> String {
        serde_json::json!({
            "session_id": session_id,
            "command": command
        })
        .to_string()
    }

    fn response_json(outcome: &HookOutcome) -> serde_json::Value {
        serde_json::from_str(&outcome.stdout_json).expect("stdout_json must be valid JSON")
    }

    #[test]
    fn deny_on_foreign_live_lease_emits_deny_action_with_reason() {
        let leases = vec![lease(3000, 1234, "dev-server")];
        let outcome = handle(&shim_input("kill 1234"), &leases, &AlwaysAlive);

        assert!(outcome.stderr_note.is_none());
        let json = response_json(&outcome);
        assert_eq!(json["action"], "deny");
        let reason = json["reason"].as_str().expect("reason must be a string");
        assert!(reason.contains("3000"));
        assert!(reason.contains("dev-server"));
    }

    #[test]
    fn allow_on_kill_of_unleased_pid_emits_allow_action() {
        let leases: Vec<Lease> = vec![];
        let outcome = handle(&shim_input("kill 9999"), &leases, &AlwaysAlive);

        assert!(outcome.stderr_note.is_none());
        let json = response_json(&outcome);
        assert_eq!(json["action"], "allow");
        assert!(json.get("reason").is_none());
    }

    #[test]
    fn allow_on_non_kill_command_emits_allow_action() {
        let leases = vec![lease(3000, 1234, "dev-server")];
        let outcome = handle(&shim_input("git status"), &leases, &AlwaysAlive);
        assert_eq!(response_json(&outcome)["action"], "allow");
    }

    #[test]
    fn allow_on_dead_lease_emits_allow_action() {
        let leases = vec![lease(3000, 1234, "dev-server")];
        let outcome = handle(&shim_input("kill 1234"), &leases, &AlwaysDead);
        assert_eq!(response_json(&outcome)["action"], "allow");
    }

    #[test]
    fn malformed_json_fails_open_with_allow_action_and_a_stderr_note() {
        let leases = vec![lease(3000, 1234, "dev-server")];
        let outcome = handle("{ not valid json", &leases, &AlwaysAlive);

        assert_eq!(
            response_json(&outcome)["action"],
            "allow",
            "malformed input must fail open (never deny)"
        );
        assert!(
            outcome
                .stderr_note
                .is_some_and(|note| note.contains("failing open")),
            "malformed input should still leave a diagnostic trail"
        );
    }

    #[test]
    fn missing_command_fails_open_with_allow_action_and_a_stderr_note() {
        let leases = vec![lease(3000, 1234, "dev-server")];
        let input = serde_json::json!({ "session_id": "abc123" }).to_string();

        let outcome = handle(&input, &leases, &AlwaysAlive);
        assert_eq!(response_json(&outcome)["action"], "allow");
        assert!(outcome.stderr_note.is_some());
    }

    #[test]
    fn empty_stdin_fails_open_with_allow_action_and_a_stderr_note() {
        let leases: Vec<Lease> = vec![];
        let outcome = handle("", &leases, &AlwaysAlive);
        assert_eq!(response_json(&outcome)["action"], "allow");
        assert!(outcome.stderr_note.is_some());
    }

    #[test]
    fn warn_on_unresolvable_process_name_emits_warn_action() {
        let leases: Vec<Lease> = vec![];
        let outcome = handle(&shim_input("pkill node"), &leases, &AlwaysAlive);

        assert!(outcome.stderr_note.is_none());
        let json = response_json(&outcome);
        assert_eq!(json["action"], "warn");
        let reason = json["reason"].as_str().expect("reason must be a string");
        assert!(reason.contains("node"));
    }

    #[test]
    fn allows_kill_of_a_lease_owned_by_the_same_session() {
        let leases = vec![lease_with_session(3000, 1234, "dev-server", "session-mine")];
        let outcome = handle(
            &shim_input_with_session("kill 1234", "session-mine"),
            &leases,
            &AlwaysAlive,
        );
        assert_eq!(
            response_json(&outcome)["action"],
            "allow",
            "own-session kill must be allowed"
        );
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
            &shim_input_with_session("kill 1234", "session-mine"),
            &leases,
            &AlwaysAlive,
        );
        assert_eq!(response_json(&outcome)["action"], "deny");
    }

    #[test]
    fn fail_closed_policy_denies_on_malformed_json() {
        let leases: Vec<Lease> = vec![];
        let outcome = handle_with_policy("{ not valid json", &leases, &AlwaysAlive, true);

        assert!(outcome.stderr_note.is_none());
        let json = response_json(&outcome);
        assert_eq!(json["action"], "deny");
        assert!(
            json["reason"]
                .as_str()
                .expect("reason must be a string")
                .contains("could not parse hook input JSON")
        );
    }

    #[test]
    fn audit_is_present_for_deny_and_warn_and_absent_for_allow() {
        let leases = vec![lease_with_session(3000, 1234, "server", "owner")];
        assert!(
            handle(
                &shim_input_with_session("kill 1234", "caller"),
                &leases,
                &AlwaysAlive
            )
            .audit
            .is_some()
        );
        assert!(
            handle(&shim_input("pkill node"), &[], &AlwaysAlive)
                .audit
                .is_some()
        );
        assert!(
            handle(&shim_input("git status"), &leases, &AlwaysAlive)
                .audit
                .is_none()
        );
    }

    #[test]
    fn plugin_snippet_is_a_pi_extension_guarding_shell_calls() {
        assert!(PLUGIN_SNIPPET.contains("export default function (pi: ExtensionAPI)"));
        assert!(PLUGIN_SNIPPET.contains(r#"pi.on("tool_call""#));
        assert!(PLUGIN_SNIPPET.contains(r#"spawnSync("portzilla", ["hook", "pi"]"#));
        assert!(PLUGIN_SNIPPET.contains("spawnSync"));
        assert!(PLUGIN_SNIPPET.contains("ctx.sessionManager?.getSessionId?.()"));
        assert!(PLUGIN_SNIPPET.contains("return { block: true, reason: verdict.reason }"));
        assert!(PLUGIN_SNIPPET.contains("ctx.ui?.notify"));
        assert!(PLUGIN_SNIPPET.contains("timeout: 5000"));
    }
}
