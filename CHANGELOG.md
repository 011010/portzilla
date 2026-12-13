# Changelog

## Unreleased

- Added kill-guard adapters for Pi (`portzilla hook pi`, `portzilla init pi`) and DeepSeek Harness (`portzilla hook deepseek`, `portzilla init deepseek`, through the official Claude Code compatibility bridge).
- Added a kill-guard adapter for Qwen Code (`portzilla hook qwen`, `portzilla init qwen`), reusing the Claude-dialect response with Qwen's `run_shell_command` tool name.
- Added kill-guard adapters for Crush, GitHub Copilot CLI and Goose (`portzilla hook crush|copilot|goose`, `portzilla init crush|copilot|goose`). Copilot's adapter always exits 0 because Copilot treats a non-zero exit as a deny; Goose's supports own-lease recognition through `AGENT_SESSION_ID`.
- Added a kill-guard adapter for Junie, the JetBrains CLI (`portzilla hook junie`, `portzilla init junie`), with model-visible warns through `additionalContext`.
- Added kill-guard adapters for Factory Droid and Augment Code (`portzilla hook factory|augment`, `portzilla init factory|augment`), normalizing their tool names and Augment's `conversation_id` onto the shared Claude-dialect logic.
- Added a kill-guard adapter for Kiro (`portzilla hook kiro`, `portzilla init kiro`) driven by its `.kiro/hooks/*.json` PreToolUse hook files.
- Added a kill-guard adapter for Kilo Code (`portzilla hook kilo`, `portzilla init kilo`) with a plugin shim over Kilo's OpenCode-compatible plugin API.
- Added a kill-guard adapter for Amp (`portzilla hook amp`, `portzilla init amp`) with a plugin shim on its `tool.call` hook.
- Added a kill-guard adapter for Cline (`portzilla hook cline`, `portzilla init cline`) with an `AgentPlugin` shim on its `beforeTool` hook.
- Updated the Kimi adapter for Kimi Code CLI: the shell tool is now `Bash`, the config lives at `~/.kimi-code/config.toml`, and own-lease recognition is possible via `KIMI_CODE_SESSION_ID`.
- Updated the OpenCode setup for the documented `plugins/` directory and the `ctx.location.directory` plugin context.
- Documented that Codex's unified `exec_command` calls match the `Bash` hook, so they are covered.
- Updated the Cursor documentation naming after the product became Grok Build (the hook contract is unchanged).

## 0.6.1

- Added the project site at <https://011010.github.io/portzilla/> and pointed the `homepage` field of both packages at it.

- Updated dependencies to the latest compatible minor and patch releases.

## 0.6.0

- Added `portzilla intent history` and the read-only MCP `intent_history` tool: a bounded, filterable journal of `claim_created`, `claim_refreshed`, `claim_taken_over` and `released` events stored atomically with the claims in `intents.json`. It is schema v3; v1 and v2 files upgrade on the next write. `intent history clear` is CLI-only and never reuses a sequence number.

- Added a dependency policy enforced by `cargo deny check` in CI: RustSec advisories (including unmaintained crates, with one documented ignore), an explicit permissive-license allowlist, duplicate-version warnings, and source restrictions. It replaces the standalone audit step with a single tool.

- Added MCP tools for file intents: `intent_claim`, `intent_who`, `intent_ls` and `intent_release`, with the same JSON shapes as the CLI. They are the only file protection on harnesses without an edit hook, and they record the holder's working copy so conflict checks work across peers.

- Added environment slots: `portzilla slot up|env|run|ls|show|down|prune` gives one worktree its own ports (as durable leases the kill guard understands), cache directories, `.env.portzilla`, and a database provisioned by configured argv commands. `up` rolls back completely on failure; `down` keeps the record when deprovision fails unless `--force`. Configured in `portzilla.toml`. Secrets never pass through portzilla.
- Added file intents to the Claude Code adapter. `PreToolUse` on `Write`/`Edit` claims the file and denies only a proven conflict; `PostToolUse` delivers the clean-merge warning as `additionalContext`, the only model-visible channel Claude Code offers. A clean edit emits no output, so the hook never bypasses the user's permission prompt. Existing Bash-only registrations must add the `Write|Edit` matcher.

## 0.5.0

- Made file intents conflict-aware: a live foreign claim no longer denies every edit. A clean merge against the holder's working copy is allowed, the holder keeps its claim, and the model reads a warning appended to the tool result; a proven conflict is denied with a reason that says so; anything unprovable (a v1 record, a git failure, an incomplete payload) is denied as before. `intents.json` is now schema v2 and records the holder's location; v1 files are read and upgraded on the next write.
- Added `portzilla intent claim|who|ls|release` to inspect and manage file claims from the shell, with `--json` output, `--ttl-secs` bounds, and an idempotent release.
- Fixed `portzilla init <harness>` output streams: the snippet or file body now goes to stdout alone and the instructions go to stderr, so redirects like `portzilla init opencode > .opencode/plugin/portzilla.js` save a file that actually loads.
- Added file-intent leases: the OpenCode shim denies a `write`/`edit` on a file another live session is editing, keyed by repository plus relative path so two worktrees of one repository collide while unrelated repositories do not.
- Rewrote the OpenCode plugin shim for the V2 plugin API. OpenCode 2.3.0 rejects the V1 shape, so the previous shim did not load.
- Dropped the OpenCode `shell.env` / `PORTZILLA_SESSION` injection: V2 has no equivalent, and it never applied to the file-intent path, which uses the session id the edit hook already provides.
- Made the test suite deterministic: dedicated non-ephemeral test-port ranges, per-test serialization, and a probe that no longer blocks its own loopback check.

## 0.4.0

- Added a bounded session flight recorder with structured audit events for lease claims, releases, transfers, pruning, and guard decisions.
- Added `portzilla history` with JSON output, filtering, pagination, and history clearing.
- Added MCP tools for lease history and structured process/port ownership queries.
- Added actor and session attribution across CLI commands, hooks, the guard wrapper, and MCP operations.
- Added community health files, issue forms, and release documentation for the project.

## 0.3.0

- Added `portzilla run` to claim a port, launch a server with the actual port in `PORTZILLA_PORT`, and transfer the lease to the verified child process.
- Added `PORTZILLA_SESSION` propagation and child exit-status forwarding for managed launches.
- Added an installable agent skill, available from `portzilla init skill`, that teaches agents to use the safe server lifecycle.
- Added bounded audit history with `portzilla history`, MCP read-only queries, lease/process lifecycle events, and structured guard deny/warn evidence.
- Added best-effort journal persistence to all hook adapters and the universal `portzilla guard` wrapper without changing their wire contracts.
- Made the release-persistence test independent of ephemeral port allocation.

## 0.2.0

- Hardened lease identity checks against PID reuse and stale ownership.
- Added the versioned state envelope (v2); older binaries cannot read v2 state files and must be upgraded before using that data directory.
- Reassignment now accounts for operating-system port occupancy.
- Added multiplatform CI coverage.
- Added optional, foreground `watch` support for lease maintenance.
- Evaluated shared hook-adapter support across integrations.

Limitations: Portzilla does not manage or kill processes. The watcher is optional and runs in the foreground; an active daemon remains future work.
