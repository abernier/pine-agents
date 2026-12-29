import fs from "node:fs";
import path from "node:path";
import dns from "node:dns/promises";
import { extractHost, extractRegistrableDomain, isCriticalDomain } from "./policy.mjs";

/**
 * Fast, OS-agnostic DNS + HTTP reachability check (zero credentials sent).
 */
export async function probeTargetHealth(loginUrl, timeoutMs = 4500) {
  const host = extractHost(loginUrl);
  if (!host) return { alive: false, reason: "Invalid URL" };

  if (host !== "localhost" && host !== "127.0.0.1") {
    try {
      await Promise.race([
        dns.lookup(host),
        new Promise((_, reject) => setTimeout(() => reject(new Error("DNS_TIMEOUT")), 2500)),
      ]);
    } catch (err) {
      const code = err?.code || err?.message || "DNS_ERR";
      if (["ENOTFOUND", "EAI_NONAME", "ENODATA"].includes(code)) {
        return { alive: false, dnsDead: true, reason: `DNS dead (${code})` };
      }
    }
  }

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const resp = await fetch(loginUrl, {
      method: "GET",
      redirect: "follow",
      signal: ctrl.signal,
      headers: {
        "user-agent": "Mozilla/5.0 (compatible; PassRotatorHealthProbe/1.0)",
      },
    });
    clearTimeout(timer);
    if (resp.status === 410) {
      return { alive: false, httpStatus: 410, reason: "HTTP 410 Gone" };
    }
    return { alive: true, httpStatus: resp.status, reason: `HTTP ${resp.status}` };
  } catch (err) {
    clearTimeout(timer);
    const msg = err?.cause?.code || err?.code || err?.name || String(err);
    if (["ENOTFOUND", "EAI_NONAME", "ERR_TLS_CERT_ALTNAME_INVALID"].includes(msg)) {
      return { alive: false, reason: `Unreachable (${msg})` };
    }
    return { alive: true, probeWarning: msg, reason: `Probe inconclusive (${msg})` };
  }
}

async function runPool(items, concurrency, fn) {
  const results = new Array(items.length);
  let idx = 0;
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (idx < items.length) {
      const cur = idx++;
      results[cur] = await fn(items[cur], cur);
    }
  });
  await Promise.all(workers);
  return results;
}

/**
 * Classifies targets in a Vault using pure DNS/HTTP reachability probes
 * and an optional caller-supplied set of priority/active domains.
 * Writes a secret-free triage report to `<vaultDir>/triage-report.md`.
 */
export async function autoClassifyVault(
  vault,
  { skipProbe = false, activeDomains = null, concurrency = 15 } = {}
) {
  const activeSet =
    Array.isArray(activeDomains) && activeDomains.length
      ? new Set(activeDomains.map((d) => extractRegistrableDomain(d.includes("://") ? d : `https://${d}`)).filter(Boolean))
      : null;

  const targets = Object.values(vault.state.targets);
  const probeCache = new Map();

  if (!skipProbe) {
    const uniqueUrls = Array.from(
      new Set(
        targets
          .filter((t) => t.status === "pending" || t.status === "protected_critical")
          .map((t) => t.url)
      )
    );
    await runPool(uniqueUrls, concurrency, async (url) => {
      const res = await probeTargetHealth(url);
      probeCache.set(url, res);
    });
  }

  const buckets = {
    critical: [],
    priority: [],
    standard: [],
    dead: [],
    protected_strong: [],
  };

  for (const t of targets) {
    if (t.status === "pending" && isCriticalDomain(t.url, vault.state.extraDenylist || [])) {
      t.status = "protected_critical";
      t.reason = `Critical denylist (${t.host})`;
    }

    const probe = probeCache.get(t.url);
    if (probe) t.probeStatus = probe.reason;

    if (t.status === "protected_strong") {
      buckets.protected_strong.push(t);
      continue;
    }

    if (t.status === "protected_critical") {
      buckets.critical.push(t);
      continue;
    }

    if (probe && probe.alive === false) {
      t.status = "dead";
      t.usage = "dead";
      t.priority = 9;
      t.reason = `Auto-triage: ${probe.reason}`;
      buckets.dead.push(t);
      continue;
    }

    const isPriority = activeSet ? activeSet.has(t.domain) : (t.reuseCount || 1) >= 2;
    if (isPriority) {
      t.usage = "active";
      t.priority = 1;
      buckets.priority.push(t);
    } else {
      t.usage = activeSet ? "inactive" : "active";
      t.priority = 2;
      buckets.standard.push(t);
    }
  }

  vault.saveStatePublic();

  const reportLines = [
    "# Password Rotation — Triage Report",
    "",
    `Generated: ${new Date().toISOString()} (zero passwords stored in this file)`,
    `- **Priority non-critical (rotate first)**: ${buckets.priority.length}`,
    `- **Standard non-critical**: ${buckets.standard.length}`,
    `- **Dead sites detected (DNS/410 — safe to delete)**: ${buckets.dead.length}`,
    `- **Protected critical (blocked by denylist — rotate manually)**: ${buckets.critical.length}`,
    `- **Protected strong & unique (untouched)**: ${buckets.protected_strong.length}`,
    "",
  ];

  const section = (title, list) => {
    reportLines.push(`## ${title} (${list.length})`, "");
    if (!list.length) {
      reportLines.push("_None._", "");
      return;
    }
    const sorted = [...list].sort((a, b) => (b.reuseCount || 1) - (a.reuseCount || 1) || a.domain.localeCompare(b.domain));
    for (const t of sorted) {
      reportLines.push(
        `- \`${t.id}\` **${t.domain}** (${t.name}) — ${t.strength}, reused ${t.reuseCount}x${t.probeStatus ? ` · ${t.probeStatus}` : ""}`
      );
    }
    reportLines.push("");
  };

  section("1. Protected critical — rotate manually", buckets.critical);
  section("2. Priority non-critical — autonomous rotation first", buckets.priority);
  section("3. Standard non-critical — autonomous rotation", buckets.standard);
  section("4. Dead sites — safe to delete from password manager", buckets.dead);

  const reportPath = path.join(vault.vaultDir, "triage-report.md");
  fs.writeFileSync(reportPath, reportLines.join("\n"), { mode: 0o600 });

  return {
    reportPath,
    counts: {
      critical: buckets.critical.length,
      priority: buckets.priority.length,
      standard: buckets.standard.length,
      dead: buckets.dead.length,
      protectedStrong: buckets.protected_strong.length,
    },
  };
}
