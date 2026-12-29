# Password Rotation Runbook

Reference guide for running large-scale (50–500+ accounts) autonomous password rotations safely, locally, and without tying yourself to any specific browser, email provider, or password manager.

## Architecture overview

```
Owner Password Manager (any: 1Password, Bitwarden, Apple, Chrome, Firefox, KeePassXC, Proton, Dashlane)
   │ 1. One-time CSV export (shredded immediately on import)
   ▼
~/.pass-rotator/ (AES-256-GCM encrypted state.json.enc + fsync WAL vault-history.jsonl.enc + chmod 400 backup)
   │ 2. Local secret-blind MCP server (pass_rotator) — LLM never sees credentials
   ▼
Isolated Background Playwright Contexts (zero focus steal, strict DOM masking, denylist + domain lock)
   │ 3. Non-secret orchestration via Pine Board (`pass-rotator`) + Live Dashboard (127.0.0.1:18765)
   ▼
On-demand native CSV export (chmod 600 temp file) -> Re-import into Password Manager -> Immediate shred
```

## Recommended wave cadence (50–500+ accounts)

1. **Wave 0 (Mock smoke test)**: run `npm test` inside `${PINE_WORKSPACE}/mcp` against local mock servers (`127.0.0.1`).
2. **Wave 1 (Canary — 3 to 5 low-stakes real accounts)**: import with `--domains "site1.com,site2.com" --keep-csv --reset` or run 5 pending targets first, verify re-import into your password manager, and confirm `--shred-exports` works cleanly.
3. **Waves 2..N (Active non-critical accounts)**: run batches of 15–25 targets across 3–5 parallel workers on the `pass-rotator` Pine Board. Re-import into your password manager after every major wave.
4. **Structured `need_human` re-analysis & recovery wave**:
   - Close duplicate/sibling entries of already-rotated services (`skip`).
   - Retry UI-blocked SPAs with `useTyping: true` and post-login Terms/Privacy consent screens.
   - Process pending reset links and retryable email/SMS OTPs in small batches of 3–5 using Pine Board `blocked` -> `board_answer`.
   - Optionally unlock intermediate tiers with `--reapply-policy --allow-unlock` while keeping Tier-0 core identity/banks/LAN permanently protected.
5. **Abandoned & obsolete cleanup**:
   - Delete `dead`, `invalid_creds`, and `passwordless` entries from your password manager to clear compromised-password warnings.
   - Rotate active `protected_critical` (banks, email, cloud infra, gov portals) manually, sorted by reuse count.

## Password manager re-import guide

| Password manager | Format flag | Re-import path |
| --- | --- | --- |
| Chrome / Google Password Manager / Brave / Edge / Arc | `chrome` | `chrome://password-manager/settings` -> **Import passwords** |
| 1Password | `1password` | 1Password app or 1Password.com -> **Import** -> CSV |
| Bitwarden / Vaultwarden | `bitwarden` | Web Vault / Desktop -> **Tools** -> **Import data** -> `Bitwarden (csv)` |
| Apple Passwords / iCloud Keychain / Safari | `apple` | Apple Passwords app (or Safari -> **File** -> **Import From** -> **Passwords CSV File**) |
| Firefox | `firefox` | `about:logins` -> menu (`...`) -> **Import from a File** |
| KeePassXC | `keepassxc` | **Database** -> **Import** -> **CSV File** |
| Proton Pass | `proton` | **Settings** -> **Import** -> CSV |
| Dashlane | `dashlane` | **Settings** -> **Import data** -> CSV |
| Other | `generic` | Standard CSV (`name,url,username,password,note`) |

Always run `--shred-exports` immediately after confirming your password manager imported the new entries.

## Troubleshooting & recovery

- **An account landed in `uncertain`**: do not panic. The encrypted WAL (`~/.pass-rotator/vault-history.jsonl.enc`) recorded both `oldPassword` and every `candidatePassword` *before* submission. You can inspect the target locally using the encrypted vault or reset it normally on the site.
- **SPA ignores `fill_secret`**: retry with `fill_secret(ref, slot, workerId, useTyping: true)` to dispatch realistic keystrokes and `input`/`change`/`blur` events.
- **Site rejects generated password complexity**: read the exact constraint from `snapshot.bodyText` and call `regenerate_new_password(targetId, { maxLength, minLength, noSymbols, disallowedChars, allowedSymbols })` (up to 3 attempts).
- **Dashboard Emergency Stop triggered**: all MCP mutating calls fail closed immediately (`EMERGENCY_STOP`). Click **Resume** on the local dashboard only when ready to continue.
- **Cross-platform key storage**:
  - macOS: Login Keychain (`security`), plus optional locally compiled Touch ID helper (`~/.pass-rotator/bin/touchid-auth`).
  - Linux: `secret-tool` (`libsecret` / GNOME Keyring / KWallet), falling back to `~/.pass-rotator/.master.key` (`chmod 600`).
