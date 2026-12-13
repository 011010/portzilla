# Kill Guard

The kill guard intercepts kill-shaped commands before they run and blocks the ones that would kill another session's live, leased process — instead of relying on the agent to remember to run `who` first.

For a high-level overview and support matrix, see [`README.md`](../README.md#kill-guard).

## How it works

The guard itself (`src/guard.rs`) is harness-agnostic: it takes a shell command string and the current lease list and returns a verdict, with no knowledge of Claude Code, Cursor, Gemini CLI, Codex CLI, Kimi CLI, OpenCode, Windsurf, or any other tool. Each harness gets a thin adapter over the same core (`src/claude_code.rs`, `src/cursor.rs`, `src/gemini.rs`, `src/codex.rs`, `src/kimi.rs`, `src/opencode.rs`, `src/windsurf.rs`, `src/deepseek.rs`, `src/pi.rs`) that only translates the harness's hook payload in and its response shape out — adding a new harness means writing another adapter like these, never touching the guard itself.

### Adapter boundary

All seven adapters own their harness payload parsing and wire-compatible
response rendering. Claude Code, Codex, Cursor, and Gemini CLI use JSON
contracts; Kimi CLI and Windsurf use exit-code contracts; OpenCode uses its
`{ action, reason }` JSON protocol. This includes each harness's stdout/stderr
behavior and exit codes. The shared `hook_common::evaluate` path delegates
normalized command evaluation to the guard core. External contracts remain
harness-specific: adapters do not share a response schema or impose one
harness's failure and exit semantics on another.

It recognizes:

- `kill <pid>` / `kill -9 <pid>` — explicit PIDs, including `sudo kill ...`, `FOO=1 kill ...` (leading env-var assignments), and `/usr/bin/kill ...` (matched by basename)
- `pkill <name>` / `killall <name>` — process names (can't be resolved to a specific lease, so this only ever warns, never denies)
- `lsof -ti:<port> | xargs kill` (and the `lsof -ti :<port>` / `-9` variants) — only when actually piped together, not merely run one after another with `;`/`&&`
- `fuser -k <port>/tcp` (and `/udp`) — a bare `fuser -k <port>` with no protocol suffix is not treated as a port kill, matching real `fuser`'s own argument parsing
- `npx kill-port <port>` / `kill-port <port>` (including `npx -y kill-port ...` / `npx --yes kill-port ...`)

Leading wrapper prefixes are stripped before the verb is read, so the kill intent is detected whether it appears directly or behind one of `env`, `command`, `exec`, `nohup`, `builtin`, or any combination with `sudo` — `sudo env FOO=1 command kill <pid>` resolves to `kill <pid>`. A leading `sh -c '<payload>'` invocation is also unwrapped (the same shape the universal `guard` wrapper handles for argv), so a kill hidden inside the payload is detected through the hook adapters too.

For each, it resolves the target PID or port against the lease registry and decides:

- **Allow** — no kill intent detected, the target has no live lease, the lease is dead, or the lease is yours (you're allowed to kill/restart your own claimed process — see "Session ownership" below).
- **Deny** — the target has a live lease owned by someone else. The explanation names the port, PID, and tag, and says what to do instead: check `portzilla who <port>`, claim a different port, or ask before proceeding if the lease looks stale.
- **Warn** — a kill intent was detected but can't be resolved to a specific port/PID (killing by process name). portzilla can't verify safety here, so it surfaces a warning instead of silently allowing or incorrectly denying.

This is intentionally not a real shell parser — see the module doc comment in `src/guard.rs` for the exact approximation (split on `|`/`;`/`&&`/`||`, look at each segment's first word) and its tested boundaries, e.g. `killall-whatever` doesn't trigger `killall` detection, and `echo "kill 123"` doesn't trigger `kill` detection. False negatives are an accepted tradeoff; false positives are not.

## Setup per harness

### Claude Code

```console
$ portzilla init claude-code
```

prints the exact `.claude/settings.json` snippet to add (project-level `.claude/settings.json` or user-level `~/.claude/settings.json`), registering `portzilla hook claude-code` on two events. This only prints instructions — it never writes to your settings file.

- `PreToolUse` with matcher `Bash|Write|Edit`: the `Bash` branch is the kill guard; the `Write`/`Edit` branch applies file intents.
- `PostToolUse` with matcher `Write|Edit`: delivers the clean-merge warning as `additionalContext` on the tool result, which is the only model-visible channel Claude Code offers (its `PreToolUse` output has no `additionalContext`).

A `Warn` verdict from the kill guard (a kill by process name, which cannot be resolved to a lease) reaches the **user** through `systemMessage` and never reaches the model: `PreToolUse` has no non-blocking, model-visible channel. The adapter used to emit `additionalContext` there anyway; that field does not exist on this event, so it was inert.

If you registered the older Bash-only snippet, update it: until the matcher includes `Write|Edit`, edits are not guarded. The snippet also matters in a second way — the clean path emits **no output at all**, so the hook never skips your permission prompt; only a proven conflict denies.

For session ownership to resolve end to end, claim with the session id Claude Code exposes to Bash tool subprocesses (verified against the Claude Code environment variables reference — `CLAUDE_CODE_SESSION_ID` "matches the `session_id` field in the hook JSON input" for Bash, PowerShell, and hook subprocesses):

```console
$ portzilla claim 3000 --tag "vite dev" --session "$CLAUDE_CODE_SESSION_ID"
```

### Cursor

```console
$ portzilla init cursor
```

prints the `.cursor/hooks.json` snippet (project `.cursor/hooks.json` or user `~/.cursor/hooks.json`), registering `portzilla hook cursor` as a `beforeShellExecution` hook. Cursor's own hook runner already fails open by default on a hook crash/timeout/invalid-JSON (unless `failClosed: true` is set, which this setup does not ask for).

Cursor does not currently expose `conversation_id` to the shell commands it runs — only to the hook payload itself (verified: the hooks doc's own "Environment Variables" table lists `CURSOR_PROJECT_DIR`, `CURSOR_VERSION`, `CURSOR_USER_EMAIL`, `CURSOR_TRANSCRIPT_PATH`, `CURSOR_CODE_REMOTE`, and `CLAUDE_PROJECT_DIR` — none of them a session/conversation id, and that table is explicitly scoped to what the hook script receives, not the agent's own commands). So there is currently no `--session` value a Cursor-driven claim can use to be recognized as its own later. Foreign-lease protection still works fully; own-lease recognition doesn't yet, pending Cursor documenting such a variable.

### Gemini CLI

```console
$ portzilla init gemini
```

prints the `.gemini/settings.json` snippet (project `.gemini/settings.json`, user `~/.gemini/settings.json`, or system `/etc/gemini-cli/settings.json`), registering `portzilla hook gemini` as a `BeforeTool` hook matched on the `run_shell_command` tool.

Two things are worth knowing here, both found during verification rather than assumed: first, hook registration lives in `settings.json`, not a standalone `hooks/hooks.json` file inside an extension directory — the current reference documents only the `settings.json`-based mechanism. Second, `run_shell_command`'s own subprocess (the agent's actual shell commands) is only ever given `GEMINI_CLI=1` — a bare presence flag, not a session id (`GEMINI_SESSION_ID` exists, but is documented as available to hook script subprocesses, not shell-tool subprocesses) — so, same as Cursor, own-lease recognition isn't available yet.

### Codex CLI

```console
$ portzilla init codex
```

prints the exact `.codex/hooks.json` snippet to add (project-level `.codex/hooks.json` or user-level `~/.codex/hooks.json`), registering `portzilla hook codex` as a `PreToolUse` hook matched on `Bash`. Codex's hooks are [generally available](https://developers.openai.com/codex/hooks); project-level hooks are only loaded once the project's `.codex/` layer is trusted (Codex asks you to review/trust new hooks — see its `/hooks` command).

Codex's own env-vars reference does not expose the session id to the shell commands the agent runs — only to the hook payload itself — so, same as Cursor and Gemini CLI, own-lease recognition isn't available yet. Deny reasons do reach the model (`permissionDecisionReason`), and `Warn` verdicts ride the `additionalContext` field Codex adds to the model's context.

### DeepSeek Harness

```console
$ portzilla init deepseek
```

prints a Claude Code-style `hooks.json` fragment plus the Cordis patch entry that mounts DeepSeek's official `@deepseek-ai/dsh-hooks-claude-code` bridge on it. DeepSeek's payload and response are the Claude Code dialect; only the tool names are lowercase (`bash`, `write`, `edit`), and `portzilla hook deepseek` normalizes them before delegating to the shared Claude-dialect logic. DeepSeek exposes `DSH_SESSION_ID` to its shell commands, so own-lease recognition works. The harness is in developer preview and the bridge is experimental; the config is read once at startup.

### Pi

```console
$ portzilla init pi
```

prints the full source of a Pi extension shim to save as `.pi/extensions/portzilla.ts` (project, after project trust) or `~/.pi/agent/extensions/portzilla.ts` (user). Pi extensions run in-process, so the shim subscribes to `tool_call`, shells out to `portzilla hook pi`, and returns `{ block: true, reason }` on a deny. Pi exposes `PI_SESSION_ID` to its shell commands, so own-lease recognition works. A warn is surfaced to the user only: `tool_call` has no documented non-blocking model-visible channel. File-edit protection is not wired in this shim yet; use the MCP `intent_*` tools for that.

### Crush

```console
$ portzilla init crush
```

prints the `crush.json` (or `crushrc`) fragment that registers `portzilla hook crush` as a `PreToolUse` hook on `^bash$`. Crush's hooks are explicitly Claude Code-compatible (same payload names, output forms, and exit codes), so the adapter only normalizes Crush's lowercase tool names. Hooks are preliminary in Crush. Own-lease recognition is not available: the shell tool does not document the session id in its environment.

### GitHub Copilot CLI

```console
$ portzilla init copilot
```

prints a `hooks.json` fragment for `.github/hooks/` (repository) or `~/.copilot/hooks/` (user) registering `portzilla hook copilot` on `preToolUse`. Both payload dialects are accepted (camelCase `preToolUse` and VS Code-compatible `PreToolUse`, the latter using Claude tool names). Copilot CLI treats a hook crash or non-zero exit as a **deny** even when the JSON says allow, so the adapter always exits 0 and renders an explicit decision; fail-open is preserved by default, fail-closed under `PORTZILLA_FAIL_CLOSED=1`.

### Goose

```console
$ portzilla init goose
```

prints the two files for a goose hook plugin: `plugin.json` and `hooks/hooks.json`, to place under `~/.agents/plugins/portzilla/` (user) or `.agents/plugins/portzilla/` (project). The rule matches `^shell$` and runs `portzilla hook goose`; exit 2 with stderr blocks the call. `on_failure` defaults to `allow`, matching Portzilla's fail-open default. Own-lease recognition works: Goose exposes `AGENT_SESSION_ID` to the shell commands of its Developer extension.

### Junie (JetBrains CLI)

```console
$ portzilla init junie
```

prints the `~/.junie/config.json` fragment registering `portzilla hook junie` on `PreToolUse` for `Bash|powershell`. A deny is rendered as Junie's decision JSON (`decision: "deny"` + `reason`, which the model receives), and a warn rides `additionalContext`, which Junie adds to the model context. The adapter always exits 0. Project-local hooks are ignored by default; pass them with `--config-location` if you want them. Own-lease recognition is not available: the shell environment is not documented to carry the session id.

### Factory Droid

```console
$ portzilla init factory
```

prints the `hooks.json` fragment (`.factory/` project, `~/.factory/` user) registering `portzilla hook factory` on the `Execute` shell tool. The payload and response are Claude Code-shaped; the adapter only normalizes Droid's tool names. Own-lease recognition is not available.

### Augment Code

```console
$ portzilla init augment
```

prints the `settings.json` fragment (`~/.augment/` or `.augment/` in the workspace) registering `portzilla hook augment` on `bash`. Augment's payload carries `conversation_id` instead of `session_id`; the adapter renames it and normalizes the lowercase tool names before sharing the Claude-dialect logic. Own-lease recognition is not claimed: the conversation id is documented for the hook environment, not for the agent's shell commands.

### Kiro

```console
$ portzilla init kiro
```

prints a `.kiro/hooks/portzilla.json` hook file (global `~/.kiro/hooks/` in CLI V3) with `trigger: "PreToolUse"`, the `shell` category matcher and a command action running `portzilla hook kiro`. Kiro passes the session context as JSON on stdin and exit 2 blocks the tool call. Own-lease recognition is not available: no variable exposing the session id to the agent's shell commands is documented.

### Kilo Code

```console
$ portzilla init kilo
```

prints the full source of a Kilo plugin shim to save as `.kilo/plugin/portzilla.ts` (project) or `~/.config/kilo/plugin/portzilla.ts` (user). Kilo's plugin API is the OpenCode plugin API: `tool.execute.before` can mutate arguments or throw to block, `tool.execute.after` can rewrite the result, and `shell.env` injects environment variables. The shim shells out to `portzilla hook kilo`; a deny throws with the reason, and a warn is appended to the tool result. Own-lease recognition works when claims use the `sessionID` the shim forwards.

### Amp

```console
$ portzilla init amp
```

prints the full source of an Amp plugin shim to save as `.amp/plugins/portzilla.ts` (project) or `~/.config/amp/plugins/portzilla.ts` (system), then reload the configuration. The plugin subscribes to `tool.call`, reads the shell command through `amp.helpers.shellCommandFromToolCall`, shells out to `portzilla hook amp`, and returns `{ action: "reject-and-continue", message }` on deny. Own-lease recognition is not automatic: the thread id is available to the plugin but not to the shell commands, so claims cannot be tagged from the shell environment.

### Cline

```console
$ portzilla init cline
```

prints the full source of a Cline `AgentPlugin` shim. Save it and register it through `pluginPaths` in the session config (or install it with the Cline CLI). The plugin's `beforeTool` hook shells out to `portzilla hook cline` and returns `{ skip: true, reason }` on deny; a warn becomes `appendContext`. Cline budgets each plugin hook at 3 seconds, so the shim's subprocess timeout is 2.5 seconds. Own-lease recognition is not automatic: the session id is available to the plugin but not to the agent's shell commands.

### Kimi Code CLI

```console
$ portzilla init kimi
```

prints the exact `~/.kimi-code/config.toml` snippet to add, registering `portzilla hook kimi` as a `[[hooks]]` entry on `PreToolUse` matched on `Bash`. Kimi's hooks are Beta (implementation details may change). Legacy data under `~/.kimi/` is migrated with `kimi migrate`.

Kimi's `PreToolUse` contract is exit-code driven rather than JSON-response driven: `portzilla hook kimi` exits 2 (with the reason on stderr, which Kimi feeds back to the model) to deny, and prints `Warn` explanations as plain text on stdout, which Kimi adds to the model's context on allow. Unlike Cursor/Gemini/Codex, Kimi Code CLI exposes `KIMI_CODE_SESSION_ID` to the commands its Bash tool runs, so own-lease recognition is possible by claiming with that session id (the docs do not explicitly cross-reference it with the hook payload's `session_id`, so the match is assumed, not proven).

### OpenCode

```console
$ portzilla init opencode
```

prints the full source of the `portzilla.js` plugin shim to save as `.opencode/plugins/portzilla.js` (project) or `~/.config/opencode/plugins/portzilla.js` (user), then restart OpenCode — plugins load once at startup, not hot-reloaded. Your editor needs `portzilla` on PATH. OpenCode hooks run in-process as JS/TS plugin modules, which is why this harness uses a shim instead of running `portzilla` as the hook directly.

The shim itself is the only thing on stdout; the instructions around it go to stderr. Save it directly with a redirect:

```console
$ mkdir -p .opencode/plugins && portzilla init opencode > .opencode/plugins/portzilla.js
```

Piping the command's whole terminal output into the file used to drag the prose into the module, which then failed to build — silently, because the guard is fail-open by design.

The shim uses OpenCode's **V2** plugin shape (`export default { id, async setup(ctx) }`). OpenCode 2.3.0 rejects the V1 shape — an async function returning a hooks object — with `Plugin must export a default definition with an id and an effect or setup function`, so a V1 shim silently does not load.

It registers one `ctx.tool.hook("execute.before", ...)` and branches on the tool:

- `write` / `edit`: asks for a file intent on `event.input.path`, sending the pending edit. A file held by another live session is checked against the holder's working copy: a **proven conflict** throws before the edit runs; a **clean merge** is allowed and the holder keeps its claim; anything unprovable denies as before (see [File intents](../README.md#file-intents-opencode)).
- `shell`: asks the kill guard about `event.input.command`.
- Anything else: returns untouched.

A deny throws, and OpenCode surfaces the reason to the model as a tool error. A clean-merge warning is delivered by a second hook, `ctx.tool.hook("execute.after", ...)`, which pushes a text part onto `event.result.content` — verified on OpenCode 2.3.0, where `result.output` is an object and mutating it never reaches the model. If the result has no content array the warning falls back to `console.warn` (log only).

Ownership is per session, and each `opencode run` invocation starts a new one. In the TUI a conversation keeps its session; scripted runs on the same file wait for the TTL unless you free the claim with `portzilla intent release <path> --session <id>`.

`shell.create.before` is deliberately not registered: its event carries no session id, so a shell command cannot be attributed to a session and the `PORTZILLA_SESSION` handoff used by the V1 shim has no V2 equivalent. Claims made from OpenCode's shell therefore get no own-lease recognition from the kill guard. File intents are unaffected, because the edit hook receives `sessionID` directly.

This section covers kill-guard setup only. The `portzilla` agent skill (starting servers with `portzilla run`) is installed separately and explicitly — `mkdir -p .opencode/skills/portzilla && portzilla init skill > .opencode/skills/portzilla/SKILL.md` — because `init skill` prints the skill file to stdout instead of writing configuration. The skill never sets up kill protection; explicit kill-guard requests go through `portzilla init opencode` on this page.

### Windsurf

```console
$ portzilla init windsurf
```

prints the exact `.windsurf/hooks.json` snippet to add, registering `portzilla hook windsurf` as a `pre_run_command` hook. Cascade Hooks' contract is exit-code driven: exit 2 blocks and the message on stderr reaches the agent, exit 0 allows, and Windsurf treats any other exit code as allow (fail-open). Windsurf has no non-blocking model-visible warn channel, so `Verdict::Warn` rides stderr on exit 0 — never blocks, and is visible to a human when `show_output: true` is set. `trajectory_id` reaches the hook payload but not the agent's own shell commands, so own-lease recognition isn't available yet. Note that Cascade hooks don't load at all while a workspace is open in Restricted Mode.

### Anything else: `portzilla guard`

For harnesses with no hook mechanism (Aider), and for a human or a script that just wants the guard in front of a command:

```console
$ portzilla guard -- kill 57107
portzilla guard: blocked — Port 3000 is leased to pid 57107 (tag: "next-dev") — a live process owned by another session, not a stale one. ...
$ echo $?
2
```

- **Deny** — the command is not executed at all; the explanation goes to stderr and `portzilla guard` exits `2`.
- **Warn** — a warning goes to stderr, then the command runs.
- **Allow** — the command runs with no extra output.
- `--session <S>`, or the `PORTZILLA_SESSION` environment variable if `--session` is omitted, enables own-lease recognition the same way `--session` does for `claim`.
- The command after `--` is executed directly — no shell, so pipes and compounds are not interpreted by `portzilla guard` itself. On Unix this replaces the current process via `exec`, so exit codes pass straight through as if `portzilla guard` were never there (and if the command itself can't be started, `portzilla guard` exits with the same POSIX convention a shell would: `127` if it wasn't found, `126` for any other reason — not executable, permission denied, etc.). For a pipe or compound command, wrap it in `sh -c`:

  ```console
  $ portzilla guard -- sh -c 'lsof -ti:3000 | xargs kill'
  ```

  `portzilla guard` recognizes an `sh`/`bash`/`zsh`/`dash` invocation with a `-c`-family flag (combined, like `-lc`, or separate, like `-x -c` or `--norc -c`) ahead of the payload, and analyzes the raw payload directly instead of the literal `sh -c ...` text — including recursively through a nested `sh -c "sh -c '...'"`, up to 8 levels deep. This is a targeted unwrap for that specific shape, not a shell parser: it does not follow `$(...)` command substitution, variable expansion, or backslash escaping inside the payload, and only recognizes `sh`/`bash`/`zsh`/`dash` by name (not `ksh`, `fish`, `python3 -c`, PowerShell's `-Command`, etc.) — see `src/guard_cmd.rs`'s module doc comment for the complete, current list of what it does and doesn't catch.

## Audit evidence

Every deny and warning carries bounded structured evidence into the local audit journal. Denials record the protected target, reason, and affected lease; warnings record the unresolved process name. Allows do not create events, and raw shell commands are never stored. Query the records with `portzilla history --event guard_denied` or `--event guard_warned`.

Audit writes are best-effort. If the lease store cannot record evidence, the adapter emits a warning where its protocol has a safe diagnostic channel, but the original guard verdict and harness response remain unchanged.

## Failure modes

By default, portzilla-side failures in every adapter (`hook claude-code`, `hook codex`, `hook cursor`, `hook gemini`, `hook kimi`, `hook opencode`, and `hook windsurf`) and `guard` fail open: unreadable stdin, malformed hook JSON, an unreadable lease store, and internal panics are handled through the harness's allow path with a diagnostic where supported. The harness's normal permission flow then applies as if the hook were not installed.

## Fail-closed mode (opt-in)

Set `PORTZILLA_FAIL_CLOSED=1` to convert those portzilla-side failures to a deny according to each adapter's contract. The JSON adapters use their documented deny fields, Kimi CLI and Windsurf use exit 2 with stderr, and OpenCode returns an `action: "deny"` JSON verdict. `portzilla guard` exits 2 without running the command. Default mode remains fail-open; this opt-in is for users who prefer blocking when safety cannot be verified.
