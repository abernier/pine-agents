# Tools — Pass Rotator

## Embedded secret-blind MCP server (`pass_rotator`)

Runs locally via `node ${PINE_WORKSPACE}/mcp/src/server.mjs` (configured in `mcp.json`).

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
- Store **only** non-secret metadata (`targetId`, domain, wave, status, OTP request prompt).
- Use `board_post` for wave tasks, `subagent(..., ids: [...])` for parallel pools (max 3–5 concurrent workers), `board_progress` for batch updates, and `board_done(..., outcome: "blocked")` + `board_answer` for email/SMS OTP or reset-link handoffs.

## Owner terminal CLI commands

Because this agent runs in sandboxed `safe` mode without `bash`, present these commands inside `bash` code blocks so the owner runs them with one click in their terminal:

- **Install MCP dependencies**: `cd "${PINE_WORKSPACE}/mcp" && npm install`
- **Setup / preflight**: `node "${PINE_WORKSPACE}/mcp/src/cli-setup.mjs" --check`
- **Run local mock smoke test**: `cd "${PINE_WORKSPACE}/mcp" && npm test`
- **Import password-manager CSV (auto-detects format, encrypts backup, shreds source CSV)**:
  `node "${PINE_WORKSPACE}/mcp/src/cli-import.mjs" --csv /path/to/passwords.csv --auto-classify --reset`
- **Export verified rotated passwords (native password-manager CSV in OS temp dir)**:
  `node "${PINE_WORKSPACE}/mcp/src/cli-import.mjs" --export-tmp`
- **Shred temporary export CSV immediately after re-import**:
  `node "${PINE_WORKSPACE}/mcp/src/cli-import.mjs" --shred-exports`
- **Reapply updated denylist policy**:
  `node "${PINE_WORKSPACE}/mcp/src/cli-import.mjs" --reapply-policy`
