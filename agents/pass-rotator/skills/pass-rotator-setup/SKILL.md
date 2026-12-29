---
name: pass-rotator-setup
description: "First-time setup and initialization for pass-rotator: installs embedded MCP dependencies, verifies Playwright Chromium, configures custom critical denylist, runs optional mock smoke test, and imports the owner's password CSV."
---

# Pass Rotator — First-Time Setup & Init

Walk the owner through setup **one command at a time** (in `bash` code blocks so Pine displays a Run button). Rely on your own knowledge to adapt instructions to whatever OS, browser, password manager, or email client the owner uses — never assume a specific stack.

## Step 1: Install MCP dependencies & preflight check

Have the owner run (Pine's Run button runs in the agent workspace):

```bash
cd mcp && npm install && node src/cli-setup.mjs --check
```

Check the JSON output:
- **`nodeOk`**: requires Node.js >= 22.
- **`browserAvailable`**: Playwright tries system Chrome (`channel: "chrome"`) and falls back to Playwright's bundled Chromium. If `false`, have the owner run:
  ```bash
  node mcp/src/cli-setup.mjs --install-browser
  ```

After `npm install`, call `get_status` (if `pass_rotator` MCP isn't connected yet because dependencies were just installed, ask the owner to reload/reconnect it). Note **`setup.vaultDir`** from `get_status` — this is the agent's isolated encrypted vault outside its workspace; pass `--vault-dir "<vaultDir>"` in all owner CLI commands below.

## Step 2: Configure the owner's critical denylist

The universal denylist already blocks core identity/email providers, password managers, Tailscale, and private LAN/local addresses.

Ask the owner (via `question` or a concise prompt — never ask for credentials):
1. Which **additional domains** must never be auto-rotated (their banks, tax/government portals, work SSO, personal/admin domains)?
2. Which **password manager** they use (solely so you can give them accurate export/re-import instructions in their own tool — the CSV importer itself is schema-agnostic and preserves their source columns automatically).

Save the configuration:

```bash
node mcp/src/cli-setup.mjs --vault-dir "<vaultDir>" --extra-deny "<comma,separated,domains>"
```
*(Pass `--complete` if they have no extra domains to add; optional `--locale` / `--timezone` if they want a specific browser locale.)*

## Step 3: Optional mock smoke test (recommended)

Validate the secret-blind vault, AES-256-GCM encryption, WAL durability, schema-preserving CSV export, and Playwright rotation end-to-end against local mock sites (`127.0.0.1`):

```bash
cd mcp && npm test
```

Verify `get_status` reports `setup.configured: true`.

## Step 4: Export CSV from the owner's password manager & import into vault

Give the owner concise, tailored instructions to export a CSV from **their** password manager, then have them import it into the encrypted vault (which creates an encrypted `chmod 400` backup, preserves the CSV's exact column schema for later re-import, probes dead URLs, and **shreds the plaintext source CSV automatically**):

```bash
node mcp/src/cli-import.mjs --vault-dir "<vaultDir>" \
  --csv /path/to/exported-passwords.csv \
  --auto-classify --reset
```

- If their CSV uses unusual header names, pass `--col-url`, `--col-user`, `--col-pass`, `--col-name`.
- For a cautious first real test, suggest `--domains "site1.com,site2.com" --keep-csv --reset` on 2–3 low-stakes sites first.
- If the owner wants to prioritize a specific list of active domains, they can pass `--active-domains /path/to/domains.txt`.

## Step 5: Review triage & hand off

1. Call `get_status` and share the non-secret counts (`pending`, `protected_critical`, `protected_strong`, `dead`) and the **Live Dashboard URL** (`dashboardUrl`).
2. Mention that the full secret-free triage report is at `<vaultDir>/triage-report.md`.
3. Hand off to **`pass-rotator-ops`** to start Wave 1 on the `pass-rotator` Pine Board.
