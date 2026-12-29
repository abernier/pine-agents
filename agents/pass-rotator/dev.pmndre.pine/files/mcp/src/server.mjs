#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { DEFAULT_VAULT_DIR, loadConfig } from "./config.mjs";
import { Vault } from "./vault.mjs";
import { LiveDashboard } from "./dashboard.mjs";
import { BrowserPool, findChromiumExecutable } from "./browser-pool.mjs";
import { redactDeep } from "./policy.mjs";

const vaultDir = process.env.PASS_ROTATOR_VAULT_DIR || DEFAULT_VAULT_DIR;
const cfg = loadConfig(vaultDir);
const dashboardPort = Number(process.env.PASS_ROTATOR_DASHBOARD_PORT || cfg.dashboardPort || 18765);

const vault = new Vault(vaultDir);
const dashboard = new LiveDashboard(vault, { preferredPort: dashboardPort });
const pool = new BrowserPool(vault, dashboard);

const server = new McpServer({
  name: "pass-rotator",
  version: "1.0.0",
});

function safeResult(payload) {
  const secrets = vault.getAllSecretStrings();
  const clean = redactDeep(payload, secrets);
  return {
    content: [{ type: "text", text: JSON.stringify(clean) }],
  };
}

function checkNotStopped() {
  const ctl = dashboard.checkControlState();
  if (ctl.paused) {
    throw new Error("PAUSED_BY_OWNER: Rotation is paused from the live dashboard. Wait for Resume before continuing.");
  }
}

server.tool(
  "get_status",
  "Get setup readiness, rotation counts, live dashboard URL, and pause/stop state. Contains zero secrets.",
  {},
  async () => {
    const currentCfg = loadConfig(vaultDir);
    const hasVault = vault.hasStateFile;
    const summary = hasVault ? vault.getSafeSummary() : { locked: false, encrypted: true, total: 0, counts: {}, rotatedReadyForExport: 0 };
    return safeResult({
      dashboardUrl: dashboard.url,
      paused: dashboard.paused,
      stopped: dashboard.stopped,
      setup: {
        configured: Boolean(currentCfg.configured),
        hasVault,
        vaultDir,
        passwordManager: currentCfg.passwordManager,
        otpMode: currentCfg.otpMode,
        extraDenylistCount: currentCfg.extraDenylist.length,
        browserAvailable: Boolean(findChromiumExecutable()),
        keyStorage: vault.keyProvider.backend,
      },
      summary,
      activeWorkers: Array.from(dashboard.workers.keys()),
    });
  }
);

server.tool(
  "list_targets",
  "List password-rotation targets (domain, loginUrl, status, reason). Never returns usernames or passwords.",
  {
    status: z
      .enum([
        "pending",
        "in_progress",
        "submitted",
        "rotated",
        "need_human",
        "invalid_creds",
        "passwordless",
        "uncertain",
        "dead",
        "skip",
        "protected_critical",
        "protected_strong",
        "excluded_allowlist",
      ])
      .optional(),
    limit: z.number().int().min(1).max(200).optional(),
  },
  async ({ status, limit }) => {
    return safeResult({
      dashboardUrl: dashboard.url,
      targets: vault.listSafeTargets({ status, limit: limit ?? 50 }),
    });
  }
);

server.tool(
  "claim_target",
  "Atomically claim a pending target (or specific targetId) for a workerId. Enforces critical denylist and allowlist.",
  {
    targetId: z.string().optional(),
    workerId: z.string().default("w1"),
  },
  async ({ targetId, workerId }) => {
    checkNotStopped();
    const target = vault.claimTarget({ targetId, workerId });
    if (!target) {
      return safeResult({ claimed: false, message: "No pending targets left." });
    }
    dashboard.recordEvent(workerId, `Claimed ${target.id} (${target.domain})`);
    return safeResult({ claimed: true, dashboardUrl: dashboard.url, target });
  }
);

server.tool(
  "open_url",
  "Open a URL for a claimed target in an isolated background Playwright context (zero focus steal). Enforces same-domain & denylist lock. Set allowCrossDomainOnce=true only for non-critical email password-reset links.",
  {
    targetId: z.string(),
    url: z.string(),
    workerId: z.string().default("w1"),
    allowCrossDomainOnce: z.boolean().optional(),
  },
  async ({ targetId, url, workerId, allowCrossDomainOnce }) => {
    checkNotStopped();
    const res = await pool.openUrl(workerId, targetId, url, { allowCrossDomainOnce: Boolean(allowCrossDomainOnce) });
    return safeResult(res);
  }
);

server.tool(
  "snapshot",
  "Return redacted interactive DOM elements (refs e1, e2...) and visible text for the worker's current page. Optional query filters elements by text/href/label. Password values are always masked.",
  {
    workerId: z.string().default("w1"),
    query: z.string().optional(),
  },
  async ({ workerId, query }) => {
    checkNotStopped();
    const res = await pool.snapshot(workerId, { query: query || "" });
    return safeResult(res);
  }
);

server.tool(
  "click",
  "Click an element by ref (from snapshot) and return the updated redacted snapshot.",
  {
    ref: z.string(),
    workerId: z.string().default("w1"),
  },
  async ({ ref, workerId }) => {
    checkNotStopped();
    const res = await pool.click(workerId, ref);
    return safeResult(res);
  }
);

server.tool(
  "type_text",
  "Type non-secret text (e.g. a 6-digit OTP code from owner) into a form field by ref. NEVER use for passwords or usernames — use fill_secret instead.",
  {
    ref: z.string(),
    text: z.string(),
    workerId: z.string().default("w1"),
  },
  async ({ ref, text, workerId }) => {
    checkNotStopped();
    const res = await pool.typeText(workerId, ref, text);
    return safeResult(res);
  }
);

server.tool(
  "press_key",
  "Press a keyboard key (e.g. Enter, Tab, Escape) on the current page and return the updated redacted snapshot.",
  {
    key: z.string(),
    workerId: z.string().default("w1"),
  },
  async ({ key, workerId }) => {
    checkNotStopped();
    const res = await pool.pressKey(workerId, key);
    return safeResult(res);
  }
);

server.tool(
  "fill_secret",
  "Secret-blind fill: injects username, old_password, or new_password directly in memory into ref. For new_password, generates and fsyncs to encrypted WAL BEFORE filling. Set useTyping=true for strict Vue/React SPAs. Never reveals the value.",
  {
    ref: z.string(),
    slot: z.enum(["username", "old_password", "new_password"]),
    workerId: z.string().default("w1"),
    useTyping: z.boolean().optional(),
  },
  async ({ ref, slot, workerId, useTyping }) => {
    checkNotStopped();
    const res = await pool.fillSecret(workerId, ref, slot, { useTyping: Boolean(useTyping) });
    return safeResult(res);
  }
);

server.tool(
  "regenerate_new_password",
  "Generate a new candidate password honoring site complexity rules (when a site rejects the previous candidate). Appends to fsync'd encrypted WAL without ever revealing the password.",
  {
    targetId: z.string(),
    length: z.number().int().min(8).max(64).optional(),
    minLength: z.number().int().min(8).max(64).optional(),
    maxLength: z.number().int().min(8).max(64).optional(),
    noSymbols: z.boolean().optional(),
    allowedSymbols: z.string().optional(),
    disallowedChars: z.string().optional(),
  },
  async ({ targetId, length, minLength, maxLength, noSymbols, allowedSymbols, disallowedChars }) => {
    checkNotStopped();
    const constraints = { length, minLength, maxLength, noSymbols, allowedSymbols, disallowedChars };
    vault.ensureCandidatePasswordInternal(targetId, constraints);
    const t = vault.getTargetInternal(targetId);
    dashboard.recordEvent(t.workerId || "mcp", `Regenerated candidate #${t.candidateHistory.length} for ${t.domain}`);
    return safeResult({
      ok: true,
      targetId,
      candidateIndex: t.candidateHistory.length,
      persistedInWal: true,
      constraints,
    });
  }
);

server.tool(
  "mark_submitted",
  "Record in WAL that the password-change form was submitted. Call immediately after submitting the new password, BEFORE reset_browser_context and re-login verification.",
  {
    targetId: z.string(),
    note: z.string().optional(),
  },
  async ({ targetId, note }) => {
    const target = vault.markSubmitted(targetId, note || "");
    dashboard.recordEvent(target.workerId || "mcp", `Submitted new password for ${target.domain}`);
    return safeResult({ ok: true, target });
  }
);

server.tool(
  "reset_browser_context",
  "Clear cookies and storage for a worker (fresh incognito context) to verify login with the new_password.",
  {
    workerId: z.string().default("w1"),
  },
  async ({ workerId }) => {
    checkNotStopped();
    await pool.resetContext(workerId);
    return safeResult({ ok: true, workerId });
  }
);

server.tool(
  "mark_verified",
  "Mark a target as rotated after fresh re-login with new_password succeeded. Updates encrypted WAL.",
  {
    targetId: z.string(),
    note: z.string().optional(),
  },
  async ({ targetId, note }) => {
    const target = vault.markVerified(targetId, note || "");
    dashboard.recordEvent("mcp", `VERIFIED rotation for ${target.domain}`);
    return safeResult({ ok: true, target });
  }
);

server.tool(
  "mark_status",
  "Mark a target as need_human (2FA/captcha/anti-bot), invalid_creds (old password rejected / account deleted), passwordless (migrated to magic link / email OTP only), uncertain (submitted but verification failed), dead (404/410/DNS), or skip.",
  {
    targetId: z.string(),
    status: z.enum(["need_human", "invalid_creds", "passwordless", "uncertain", "dead", "skip"]),
    reason: z.string(),
  },
  async ({ targetId, status, reason }) => {
    const target = vault.markStatus(targetId, status, reason);
    dashboard.recordEvent("mcp", `Marked ${target.domain} -> ${target.status} (${reason})`);
    return safeResult({ ok: true, target });
  }
);

server.tool(
  "close_worker",
  "Close a worker's Playwright browser context to free memory.",
  {
    workerId: z.string().default("w1"),
  },
  async ({ workerId }) => {
    await pool.closeWorker(workerId);
    return safeResult({ ok: true, workerId });
  }
);

async function main() {
  await dashboard.start();
  process.stderr.write(`[pass-rotator-mcp] Live dashboard ready at ${dashboard.url} (vault: ${vaultDir})\n`);

  const transport = new StdioServerTransport();
  await server.connect(transport);

  const shutdown = async () => {
    await pool.closeAll();
    await dashboard.close();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

main().catch((err) => {
  process.stderr.write(`[pass-rotator-mcp] Fatal error: ${err?.message || err}\n`);
  process.exit(1);
});
