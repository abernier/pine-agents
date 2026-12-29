# pass-rotator-mcp

100% local, **secret-blind** MCP server embedded in the `pass-rotator` Pine agent bundle.

## Security guarantees

- **Zero secrets exposed to the LLM**: `fill_secret` injects `username`, `old_password`, or `new_password` directly in memory into Playwright and returns `{ ok: true }`. All MCP responses pass through recursive secret redaction (`redactDeep`), and password inputs are forced masked (`type="password"`) before any snapshot or dashboard thumbnail.
- **AES-256-GCM encrypted vault + fsync WAL**: `~/.pass-rotator/state.json.enc` and append-only `~/.pass-rotator/vault-history.jsonl.enc` are encrypted with a 256-bit master key stored in macOS Keychain (with optional local Touch ID gating), Linux `libsecret` (`secret-tool`), or a fallback `chmod 600` keyfile. Every candidate password is persisted & fsync'd to the WAL **before** form submission.
- **Multi-password-manager CSV support**: auto-detects and exports native CSV formats for Chrome / Google Password Manager / Brave / Edge / Arc, 1Password, Bitwarden / Vaultwarden, Apple Passwords, Firefox, KeePassXC, Proton Pass, Dashlane, and Generic CSV.
- **On-demand temporary export + shredding**: source CSVs are backed up encrypted (`chmod 400`) and shredded on import; rotated exports are generated on demand in the OS temp folder and shredded immediately after re-import.
- **Universal critical denylist + user denylist**: blocks core identity/email providers, password managers, private LAN/Tailscale hosts, and user-defined banks/portals (`config.json` `extraDenylist`).
- **Localhost live dashboard** (`http://127.0.0.1:18765`): real-time masked thumbnails, progress counters, and Pause / Resume / Emergency Stop buttons.

## Owner CLI commands

```bash
# 1. Install dependencies (one-time)
npm install

# 2. Configure & verify environment
npm run setup -- --password-manager auto --extra-deny "mybank.com,tax.gov" --otp-mode board

# 3. Optional end-to-end smoke test against local mock sites (127.0.0.1)
npm test

# 4. Import your password manager CSV export (auto-detects format, encrypts backup, shreds source CSV)
npm run import -- --csv /path/to/passwords.csv --auto-classify --reset

# 5. Export verified rotated passwords in your password manager's native CSV format
npm run import -- --export-tmp

# 6. Shred temporary export CSV immediately after re-importing into your password manager
npm run import -- --shred-exports
```
