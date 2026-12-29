# Tools — Pass Rotator

## Embedded secret-blind MCP server (`pass_rotator`)

Runs locally via `node ${PINE_WORKSPACE}/mcp/src/server.mjs` (configured in `mcp.json`). Pure Node.js + Playwright — zero OS-specific or vendor-specific code.

| Tool | Purpose |
| --- | --- |
| `get_status` | Setup readiness, vault summary counts, active workers, live dashboard URL (`http://127.0.0.1:18765`), pause/stop flags |
| `list_targets` | Safe target listing (`id`, `domain`, `loginUrl`, `status`, `strength`, `reuseCount`, `usage`, `reason`) — zero credentials |
| `claim_target` | Atomically lock a target (`pending` or explicit `targetId`) for a `workerId`; enforces denylist & allowlist |
| `open_url` | Navigate a worker's isolated Playwright context; enforces same-domain + denylist lock (`allowCrossDomainOnce: true` only for non-critical email reset links) |
| `snapshot` | Redacted interactive DOM elements (`e1`, `e2`...) + compact visible text; supports `query` filter |
| `click` / `press_key` | Interact with elements by `ref` or keyboard key; returns fresh redacted snapshot |
| `type_text` | Enter non-secret input only (e.g. an owner-supplied 6-digit OTP code) |
| `fill_secret` | Inject `username`, `old_password`, or `new_password` directly in RAM (fsyncs encrypted WAL before filling `new_password`; supports `useTyping: true` for strict SPAs) |
| `regenerate_new_password` | Generate a new candidate honoring site rules (`length`, `minLength`, `maxLength`, `noSymbols`, `allowedSymbols`, `disallowedChars`) |
| `mark_submitted` | Record submission in encrypted WAL before context reset |
| `reset_browser_context` | Wipe cookies/storage for a worker prior to clean re-login verification |
| `mark_verified` | Mark target `rotated` after clean re-login succeeded |
| `mark_status` | Classify as `need_human`, `invalid_creds`, `passwordless`, `uncertain`, `dead`, or `skip` |
| `close_worker` | Close worker context to free memory |

## Pine Board (`pine_board`)

- Board name: `pass-rotator` (`scope: "agent"`).
- Store **only** non-secret metadata (`targetId`, domain, wave, status, OTP prompt).
- Use `board_post` for wave tasks, `subagent(..., ids: [...])` for parallel pools (3–5 workers), `board_progress` for updates, and `board_done(..., outcome: "blocked")` + `board_answer` for OTP / reset-link handoffs.

## Owner terminal CLI commands

Present these inside `bash` code blocks (the Pine Run button executes in the agent workspace). Always pass `--vault-dir "<vaultDir>"` using `setup.vaultDir` from `get_status` (isolated per-agent `${PLUGIN_DATA}/vault`, outside the workspace so the LLM cannot read it):

- **Install MCP deps & preflight**: `cd mcp && npm install && node src/cli-setup.mjs --check`
- **Install Playwright Chromium (only if `browserAvailable` is false)**: `node mcp/src/cli-setup.mjs --install-browser`
- **Save setup & custom denylist**: `node mcp/src/cli-setup.mjs --vault-dir "<vaultDir>" --extra-deny "bank.example,gov.example"`
- **Local mock smoke test**: `cd mcp && npm test`
- **Import any password-manager CSV (auto-maps columns, remembers original schema, encrypts backup, shreds source CSV)**:
  `node mcp/src/cli-import.mjs --vault-dir "<vaultDir>" --csv /path/to/passwords.csv --auto-classify --reset`
  *(Optional flags: `--col-url`, `--col-user`, `--col-pass`, `--col-name`, `--domains`, `--active-domains`, `--keep-csv`.)*
- **Export verified rotated passwords (in the original CSV schema, or `--standard-csv`)**:
  `node mcp/src/cli-import.mjs --vault-dir "<vaultDir>" --export-tmp`
- **Shred temporary export CSV immediately after re-import**:
  `node mcp/src/cli-import.mjs --shred-exports`
- **Reapply updated denylist policy**:
  `node mcp/src/cli-import.mjs --vault-dir "<vaultDir>" --reapply-policy [--allow-unlock]`
