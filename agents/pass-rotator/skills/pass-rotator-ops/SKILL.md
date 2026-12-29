---
name: pass-rotator-ops
description: "Run password rotation waves using Pine Board, parallel subagent workers, structured need_human re-analysis, provider-agnostic OTP/reset-link recovery via board_answer, schema-preserving CSV export, shredding, and cleanup checklists."
---

# Pass Rotator — Wave Operations, Board & Recovery

Follow this procedure once setup and CSV import are complete (`get_status` shows `setup.configured: true` and `summary.total > 0`).

## 1. Orchestrate waves on the Pine Board (`pass-rotator`)

Use `pine_board` with `board: "pass-rotator"`, `scope: "agent"` as the non-secret task queue:

- **Zero secrets on the board**: post only `targetId`, domain, reuse/priority metadata, wave tag, and non-secret status/prompts.
- Call `list_targets(status: "pending", limit: 200)` and prioritize highest `reuseCount` / `priority === 1` first.
- Start Wave 1 small (**5–10 low-stakes accounts**) to verify the full rotate -> export -> re-import -> shred loop; then scale to **15–25 targets per wave**.

## 2. Parallel execution with sub-agents (3–5 workers)

Post wave tasks via `board_post` and dispatch parallel workers via `subagent(..., ids: [...])` with a shared `note` assigning distinct `workerId`s (`w1`..`w5`):

- Each worker executes the **Strict per-target rotation protocol** in `AGENTS.md`:
  `claim_target` -> `open_url` -> `fill_secret` (`username`, `old_password`) -> navigate to password change -> `fill_secret` (`old_password`, `new_password`) + handle complexity constraints via `regenerate_new_password` -> `mark_submitted` -> `reset_browser_context` -> fresh re-login verification -> `mark_verified` -> `close_worker`.
- Workers update `board_progress` and settle tasks with `board_done`.
- If any tool returns `PAUSED_BY_OWNER` or `EMERGENCY_STOP`, halt immediately and report.

## 3. Structured `need_human` re-analysis & recovery waves

When autonomous waves finish, do **not** treat `need_human` as a dead end. Call `list_targets(status: "need_human", limit: 200)` and split into 5 actionable buckets:

1. **Duplicate / sibling entries of already-rotated services** (subdomains, TLD variants, SSO domains): close with `mark_status(targetId, "skip", "Duplicate of rotated target <id>")`.
2. **UI-blocked SPAs & post-login consent gates** (disabled Submit button on strict SPA forms, or mandatory Terms/Privacy checkbox after sign-in): retry once with `fill_secret(..., useTyping: true)` or tick the consent box.
3. **Live email/SMS OTP & password-reset links** (batch max **3–5 at once** so codes don't expire):
   - Advance each worker to the OTP input or trigger the reset email, and **keep the worker open** (do NOT call `close_worker`).
   - Mark the board task `board_done(id, outcome: "blocked", result: "OTP/reset needed for <domain> (worker <wId>, target <tId>)")`.
   - Present a compact table of waiting targets; the owner replies via `board_answer` (or chat) using whatever email/SMS client they have.
   - Inject OTPs with `type_text(ref, code, workerId)` or open non-critical reset URLs with `open_url(targetId, resetUrl, workerId, allowCrossDomainOnce: true)` (denylist still enforced), finish password change + clean-context verification, `mark_verified`, `close_worker`, and settle the board task `done`.
4. **Rate-limited OTPs**: note the cooldown and retry in a later wave.
5. **True manual-only accounts** (CAPTCHA/anti-bot walls, Passkey-only, hardware/TOTP 2FA, extra KYC fields): keep in `need_human` for the final prioritized manual checklist.

## 4. Optional staged denylist unlocking

Start conservatively with all sensitive domains in `extraDenylist`. Once low-stakes waves succeed, the owner may narrow `extraDenylist` in `<vaultDir>/config.json` (where `<vaultDir>` is `setup.vaultDir` from `get_status`) and run:

```bash
node mcp/src/cli-import.mjs --vault-dir "<vaultDir>" --reapply-policy --allow-unlock
```

Always keep core identity (primary email, password managers, banks, local routers/LAN) permanently protected for manual rotation.

## 5. Export to password manager & shred temp CSV (after every productive wave)

Exports are cumulative, preserve the owner's original CSV column schema automatically (pass `--standard-csv` for generic 5-column CSV), and never persist plaintext inside `<vaultDir>`:

1. Generate the temporary export CSV:
   ```bash
   node mcp/src/cli-import.mjs --vault-dir "<vaultDir>" --export-tmp
   ```
2. Give the owner concise re-import steps tailored to their password manager.
3. As soon as they confirm import succeeded, have them shred the temporary file immediately:
   ```bash
   node mcp/src/cli-import.mjs --shred-exports
   ```

## 6. Final cleanup summary

When `pending === 0`, present a concise summary covering:
- **Rotated & verified** (`rotated`)
- **Obsolete entries safe to delete from password manager** (`dead` + `invalid_creds` + `passwordless`)
- **Manual checklist** (`protected_critical` + remaining `need_human`, sorted by highest `reuseCount`)
- **Uncertain** (`uncertain`), reminding the owner that old and candidate passwords remain encrypted in `<vaultDir>/vault-history.jsonl.enc`.
