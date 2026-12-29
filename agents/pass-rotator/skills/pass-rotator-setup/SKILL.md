---
name: pass-rotator-setup
description: "First-time setup and initialization wizard for pass-rotator: installs embedded MCP server dependencies, verifies Chromium/Playwright, configures password manager format, custom critical denylist, optional macOS Touch ID, runs a local mock smoke test, and imports + triages the owner's password CSV."
---

# Pass Rotator — First-Time Setup & Init

Walk the owner through these steps **one command at a time** (each command in a `bash` code block so Pine shows a Run button). Never touch real accounts until setup and import are confirmed.

## Step 1: Install embedded MCP dependencies & check environment

If the `pass_rotator` MCP server is not connected yet (or `node_modules` is missing), ask the owner to run:

```bash
cd "${PINE_WORKSPACE}/mcp" && npm install && node src/cli-setup.mjs --check
```

Inspect the JSON output:
- **`nodeOk`**: requires Node.js >= 22.
- **`browserAvailable`**: if `false`, have the owner install Playwright Chromium:
  ```bash
  node "${PINE_WORKSPACE}/mcp/src/cli-setup.mjs" --install-browser
  ```
- **`keyStorage`**: shows `macos-keychain`, `linux-secret-tool`, or `local-keyfile`.

## Step 2: Gather owner preferences (ask via `question` or concise prompt)

Collect 4 quick preferences (nothing sensitive — never ask for passwords!):

1. **Password manager** (for native CSV import/export):
   - Chrome / Google Password Manager / Brave / Edge / Arc (`chrome`)
   - 1Password (`1password`)
   - Bitwarden / Vaultwarden (`bitwarden`)
   - Apple Passwords / iCloud Keychain (`apple`)
   - Firefox (`firefox`)
   - KeePassXC (`keepassxc`)
   - Proton Pass (`proton`)
   - Dashlane (`dashlane`)
   - Auto-detect / Generic (`auto`)
2. **Custom critical denylist (`--extra-deny`)**:
   - The universal denylist already blocks major email/identity providers (Google, Apple, Microsoft, Proton, Fastmail), password managers, Tailscale, and private LAN hosts.
   - Ask which additional domains must NEVER be auto-rotated: their **banks**, **tax/government portals**, **corporate SSO/work domains**, and **personal/admin domains** (comma-separated, e.g. `mybank.com,irs.gov,company.okta.com`).
3. **Email/SMS OTP & reset-link mode (`--otp-mode`)**:
   - **`board` (default, works with any email provider)**: when a site asks for an email/SMS OTP or reset link, the worker marks the Pine Board task `blocked`, and the owner replies with the code or link via `board_answer`.
   - **`assisted` (optional)**: owner plans to let a separate mail-capable agent help fetch OTPs/reset links when explicitly triggered.
4. **Optional hardening & browser history triage**:
   - On macOS, ask if they want **Touch ID unlock** (`--touchid`, compiles `native/touchid.swift` locally into `~/.pass-rotator/bin/touchid-auth`).
   - Ask whether to allow **optional local browser history triage** (read-only copy of Chrome/Brave/Edge/Arc/Firefox/Safari history to prioritize active accounts vs abandoned ones; pass `--no-history` to skip).

Save the configuration with one command:

```bash
node "${PINE_WORKSPACE}/mcp/src/cli-setup.mjs" \
  --password-manager <format> \
  --extra-deny "<bank1.com,gov.example,work.example>" \
  --otp-mode <board|assisted>
```
*(Add `--touchid` on macOS if desired, `--no-history` to skip history triage, and `--locale` / `--timezone` if non-default.)*

## Step 3: Verify with the local mock smoke test (recommended)

Before importing any real passwords, confirm the secret-blind vault, AES-256-GCM encryption, WAL durability, multi-PM CSV export, and Playwright rotation end-to-end against local mock servers (`127.0.0.1`):

```bash
cd "${PINE_WORKSPACE}/mcp" && npm test
```

Wait for `PASS: multi-password-manager CSV parse/export roundtrip` and `PASS: full secret-blind mock rotation`. If the `pass_rotator` MCP server was offline before `npm install`, ask the owner to reload/reconnect the MCP server (or start a fresh message) and verify `get_status` returns `setup.configured: true`.

## Step 4: Export CSV from password manager & import into encrypted vault

Give the owner the exact export instruction for their chosen password manager:
- **Chrome / Google Password Manager / Brave / Edge / Arc**: `chrome://password-manager/settings` -> Export passwords.
- **1Password**: 1Password desktop app -> File -> Export -> CSV.
- **Bitwarden / Vaultwarden**: Web Vault or Desktop -> Tools -> Export Vault -> `.csv`.
- **Apple Passwords / Safari**: Passwords app (or Safari -> File -> Export -> Passwords) -> CSV.
- **Firefox**: `about:logins` -> menu (`...`) -> Export Logins.
- **KeePassXC**: Database -> Export -> Export to CSV File.
- **Proton Pass / Dashlane**: Settings -> Export -> CSV.

Then ask the owner to run the import CLI (which creates an encrypted `chmod 400` backup inside `~/.pass-rotator/`, classifies targets, **shreds the plaintext source CSV automatically**, and protects strong unique passwords + critical domains):

```bash
node "${PINE_WORKSPACE}/mcp/src/cli-import.mjs" \
  --csv /path/to/exported-passwords.csv \
  --auto-classify --reset
```

*(Tip: for a cautious first real test, run with `--domains "site1.com,site2.com" --keep-csv --reset` on 2–3 low-stakes accounts first.)*

## Step 5: Review triage & hand off to wave operations

1. Call `get_status` and present the non-secret counts (`pending`, `protected_critical`, `protected_strong`, `dead`) plus the **Live Dashboard URL** (`dashboardUrl`).
2. Remind the owner that the full secret-free triage report is saved locally at `~/.pass-rotator/triage-report.md`.
3. Hand off to **`pass-rotator-ops`** to initialize the `pass-rotator` Pine Board and start Wave 1!
