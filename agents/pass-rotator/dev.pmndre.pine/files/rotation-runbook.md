# Password Rotation Runbook

Principles and operating rhythm for large-scale (50–500+ accounts) autonomous password rotation — 100% local, secret-blind, and agnostic of OS, browser, email client, or password manager.

## Architecture

```
Any Password Manager (CSV export, shredded immediately on import)
   │
   ▼
Isolated vault (<vaultDir> via PLUGIN_DATA/vault, outside workspace: AES-256-GCM state.json.enc + fsync WAL vault-history.jsonl.enc + chmod 400 backup)
   │
   ▼
Local Secret-Blind MCP Server (pass_rotator) — LLM never sees credentials
   │
   ▼
Isolated Playwright Contexts (zero focus steal, DOM masking, denylist + domain lock)
   │  + Pine Board (`pass-rotator`) for wave parallelism & universal OTP/reset handoffs
   │  + Local Live Dashboard (127.0.0.1:18765) with Pause / Resume / Emergency Stop
   ▼
On-demand schema-preserving CSV export (chmod 600 temp file) -> Re-import -> Immediate shred
```

## Wave cadence

1. **Wave 0 — Mock smoke test**: `cd mcp && npm test` against local `127.0.0.1` mock sites.
2. **Wave 1 — Canary (3–5 low-stakes accounts)**: validate the full rotate -> export -> re-import -> shred loop.
3. **Waves 2..N — Bulk non-critical accounts**: 15–25 targets per wave across 3–5 parallel workers on the `pass-rotator` Pine Board; export & re-import after every productive wave.
4. **Recovery wave — Structured `need_human` re-analysis**:
   - Close duplicates/siblings of already-rotated services (`skip`).
   - Retry UI-blocked SPAs (`useTyping: true`) and post-login Terms/Privacy gates.
   - Process email/SMS OTPs and password-reset links 3–5 at a time via Pine Board `blocked` -> `board_answer`.
   - Optionally unlock intermediate domains with `--reapply-policy --allow-unlock` while keeping Tier-0 identity/banks/LAN permanently protected.
5. **Cleanup**: delete `dead`, `invalid_creds`, and `passwordless` entries from the password manager, and rotate remaining `protected_critical` / CAPTCHA accounts manually (highest reuse count first).

## Security & recovery notes

- **Key management**: pure Node.js AES-256-GCM using `<vaultDir>/.master.key` (`chmod 600`), or an external 64-hex-char `PASS_ROTATOR_KEY` env var if the owner prefers wrapping it with their own OS keychain.
- **Schema-preserving CSV**: the importer records the source CSV's header row and column layout so `--export-tmp` emits a drop-in CSV matching the owner's password manager without maintaining hardcoded vendor formats (use `--standard-csv` for universal `name,url,username,password,note`).
- **`uncertain` targets**: both `oldPassword` and every generated `candidatePassword` are fsync'd to `<vaultDir>/vault-history.jsonl.enc` *before* form submission, so no password is ever lost on mid-flight errors.
- **Emergency Stop**: clicking **Emergency Stop** on `http://127.0.0.1:18765` immediately halts all mutating MCP calls (`EMERGENCY_STOP`) until explicitly resumed.
