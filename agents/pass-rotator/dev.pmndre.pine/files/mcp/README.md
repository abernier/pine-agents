# pass-rotator-mcp

100% local, **secret-blind** pure-Node + Playwright MCP server embedded in the `pass-rotator` Pine agent bundle. Zero OS-specific branches, zero hardcoded password-manager or browser vendor matrices.

## Security guarantees

- **Zero secrets exposed to the LLM**: `fill_secret` injects `username`, `old_password`, or `new_password` directly in RAM into Playwright and returns `{ ok: true }`. All MCP responses pass through recursive secret redaction (`redactDeep`), and password inputs are forced masked (`type="password"`) before snapshots and dashboard frames.
- **AES-256-GCM encrypted vault + fsync WAL**: `~/.pass-rotator/state.json.enc` and append-only `~/.pass-rotator/vault-history.jsonl.enc` are encrypted with a 256-bit key (`~/.pass-rotator/.master.key` in `chmod 600`, or external `PASS_ROTATOR_KEY`). Every candidate password is persisted & fsync'd to the WAL **before** form submission.
- **Schema-preserving CSV import/export**: auto-maps columns from any password manager CSV and remembers the exact source headers so `--export-tmp` round-trips back cleanly (or pass `--standard-csv` for universal 5-column CSV).
- **Zero plaintext leftovers**: source CSVs are backed up encrypted (`chmod 400`) and shredded on import; exports are created on demand in the OS temp folder and shredded immediately after re-import.
- **Critical denylist + domain lock**: blocks core identity/email providers, password managers, private LAN/local hosts, and user-defined domains (`extraDenylist`).
- **Localhost live dashboard** (`http://127.0.0.1:18765`): real-time masked thumbnails, progress counters, and Pause / Resume / Emergency Stop buttons.

## Owner CLI commands

```bash
# 1. Install dependencies & verify environment
npm install && npm run setup -- --check

# 2. Configure custom critical denylist (banks, gov portals, work SSO...)
npm run setup -- --extra-deny "mybank.example,tax.gov"

# 3. Optional end-to-end smoke test against local mock sites (127.0.0.1)
npm test

# 4. Import any password-manager CSV (encrypts backup, preserves schema, probes dead URLs, shreds source CSV)
npm run import -- --csv /path/to/passwords.csv --auto-classify --reset

# 5. Export verified rotated passwords (matches source CSV schema by default)
npm run import -- --export-tmp

# 6. Shred temporary export CSV immediately after re-import
npm run import -- --shred-exports
```
