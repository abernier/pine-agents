---
name: pass-rotator-ops
description: "Run password rotation waves using Pine Board, parallel subagent workers, provider-agnostic OTP/reset-link recovery via board_answer, native password-manager CSV export, shredding, and obsolete-account cleanup checklists."
---

# Pass Rotator — Wave Operations, Board & OTP Recovery

Follow this procedure once setup and CSV import are complete (`get_status` shows `setup.configured: true` and `summary.total > 0`).

## 1. Initialize & maintain the Pine Board (`pass-rotator`)

Use `pine_board` with `board: "pass-rotator"`, `scope: "agent"` as the non-secret orchestration queue:

- **Never put usernames, emails, or passwords on the board** — only `targetId`, domain, priority/reuse metadata, wave tag, and status/reason.
- Call `list_targets(status: "pending", limit: 200)` and prioritize **active** accounts (`usage === "active"`, highest `reuseCount` first).
- Create wave tasks in batches of **10–25 targets** (start Wave 1 small: 5–10 targets so the owner builds confidence):
  - `board_post(board: "pass-rotator", scope: "agent", type: "task", text: "[Wave 1] Rotate t0012 (example.com) — weak, reused 14x")`
  - Or post 3–5 batch tasks (`[Wave 2 / Batch A] Rotate targets: t0015, t0016, t0017, t0018, t0019`) when running larger waves.

## 2. Parallel execution with sub-agents (max 3–5 workers)

Dispatch wave tasks in parallel using `subagent` with `ids: [...]` (pointing to the board task IDs) and a shared `note` assigning distinct `workerId`s (`w1`, `w2`, `w3`, ...) so Playwright contexts never collide:

- Each worker follows the **Strict per-target rotation protocol** in `AGENTS.md`:
  1. `claim_target(targetId, workerId)`
  2. `open_url` -> `fill_secret` (`username`, `old_password`) -> `click`
  3. Navigate to `wellKnownChangeUrl` (or account security page)
  4. `fill_secret` (`old_password`, `new_password`) -> submit -> handle complexity rules via `regenerate_new_password` if needed
  5. `mark_submitted` -> `reset_browser_context` -> fresh re-login with `new_password` -> `mark_verified`
  6. Update `board_progress` between targets and `board_done(id, outcome: "done", result: "...")`
  7. Call `close_worker(workerId)` when finished.
- If any worker receives `PAUSED_BY_OWNER` or `EMERGENCY_STOP`, halt the wave immediately and report to the owner.

## 3. Structured `need_human` re-analysis & recovery waves

After standard autonomous waves finish, do **not** treat `need_human` as a dead-end bucket. Call `list_targets(status: "need_human", limit: 200)` and classify them into 5 actionable sub-buckets:

1. **Duplicate / sibling entries of already-rotated accounts** (same service across subdomains, TLD variants, or SSO redirect domains): close cleanly with `mark_status(targetId, "skip", "Duplicate of rotated target <id>")` so they stop inflating `need_human`.
2. **UI-blocked SPAs & post-login consent gates** (disabled Submit button on strict React/Vue/ForgeRock forms, or a mandatory Terms/Privacy/Cookie checkbox after sign-in succeeded): retry once using `fill_secret(..., useTyping: true)` or tick the consent checkbox before marking `need_human`.
3. **Pending password-reset links & retryable email/SMS OTPs**: run a small **live OTP/reset wave** (max **3–5 targets at once** so codes don't expire before the owner replies):
   - Trigger the login/reset flow up to the exact OTP input screen (or password-reset email request) and **keep the worker context open** (do NOT call `close_worker`).
   - Mark each board task `board_done(id, outcome: "blocked", result: "OTP/reset requested for <domain> (worker <wId>, target <tId>). Reply with the code or reset link.")`.
   - Present a concise table of waiting tasks so the owner can paste the codes/links (from any email provider — Gmail, Proton, Fastmail, Apple Mail, Outlook — or SMS) via `board_answer` or in chat.
   - Inject OTPs with `type_text(ref, code, workerId)` or open non-critical reset links with `open_url(targetId, resetUrl, workerId, allowCrossDomainOnce: true)` (critical denylist remains strictly enforced), complete the password change, `mark_submitted`, `reset_browser_context`, verify re-login, `mark_verified`, `close_worker`, and settle the board task `outcome: "done"`.
4. **Rate-limited OTPs**: note the cooldown window and retry in a later wave rather than looping.
5. **True manual-only accounts** (hard CAPTCHA/Cloudflare/anti-bot walls, Passkey-only, hardware/TOTP 2FA, or extra KYC/ID fields): keep in `need_human` for the final prioritized manual checklist.

## 4. Staged denylist unlocking (optional)

Start conservatively with all critical/sensitive domains in `extraDenylist`. Once low-stakes waves succeed and the owner trusts the pipeline, they can optionally narrow `extraDenylist` in `~/.pass-rotator/config.json` and run:

```bash
node "${PINE_WORKSPACE}/mcp/src/cli-import.mjs" --reapply-policy --allow-unlock
```

Always keep Tier-0 core identity (primary email, password managers, banks, local routers/LAN) permanently protected for manual rotation.

## 5. Export to password manager & shred temporary CSV (after every wave)

Never leave rotated passwords only in the encrypted WAL — prompt the owner to re-import after every productive wave (exports are cumulative and idempotent; most password managers deduplicate already-imported entries cleanly):

1. Generate the temporary export CSV in the owner's native password-manager format:
   ```bash
   node "${PINE_WORKSPACE}/mcp/src/cli-import.mjs" --export-tmp
   ```
   *(Pass `--format <chrome|1password|bitwarden|apple|firefox|keepassxc|proton|dashlane|generic>` to override, or `--include-abandoned` to include abandoned accounts.)*
2. Share the returned `csvPath` and `importHint` (how to import into their password manager).
3. As soon as the owner confirms the import succeeded, have them shred the temporary file immediately and verify zero export files remain:
   ```bash
   node "${PINE_WORKSPACE}/mcp/src/cli-import.mjs" --shred-exports
   ```

## 6. Final cleanup & manual checklist

When `pending === 0`, produce a concise final summary table with:
- **Rotated & verified** (`rotated`): already re-imported into password manager.
- **Safe to delete from password manager** (`dead` + `invalid_creds` + `passwordless`): obsolete entries that inflate security-checkup warnings.
- **Manual human action required** (`protected_critical` active + `need_human` with CAPTCHA/SSO/2FA), sorted by highest `reuseCount` first so the owner fixes the highest-risk accounts first.
- **Uncertain** (`uncertain`): highlight prominently — both old and candidate passwords remain safely stored in `~/.pass-rotator/vault-history.jsonl.enc`.
