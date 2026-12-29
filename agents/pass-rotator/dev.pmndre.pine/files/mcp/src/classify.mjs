import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import dns from "node:dns/promises";
import { execFileSync } from "node:child_process";
import { extractHost, extractRegistrableDomain, isCriticalDomain } from "./policy.mjs";

const CHROME_EPOCH_OFFSET_US = 11644473600000000;
const SAFARI_EPOCH_OFFSET_S = 978307200; // 2001-01-01

function chromeTimeToIso(chromeUs) {
  if (!chromeUs || Number.isNaN(Number(chromeUs))) return null;
  const ms = Math.floor((Number(chromeUs) - CHROME_EPOCH_OFFSET_US) / 1000);
  if (ms <= 0 || ms > Date.now() + 86400000 * 365) return null;
  return new Date(ms).toISOString();
}

function unixUsToIso(unixUs) {
  if (!unixUs || Number.isNaN(Number(unixUs))) return null;
  const ms = Math.floor(Number(unixUs) / 1000);
  if (ms <= 0 || ms > Date.now() + 86400000 * 365) return null;
  return new Date(ms).toISOString();
}

function safariSecToIso(sec) {
  if (!sec || Number.isNaN(Number(sec))) return null;
  const ms = Math.floor((Number(sec) + SAFARI_EPOCH_OFFSET_S) * 1000);
  if (ms <= 0 || ms > Date.now() + 86400000 * 365) return null;
  return new Date(ms).toISOString();
}

function hasSqlite3Cli() {
  try {
    execFileSync("sqlite3", ["--version"], { stdio: ["ignore", "pipe", "ignore"] });
    return true;
  } catch {
    return false;
  }
}

function discoverBrowserHistorySources() {
  const home = os.homedir();
  const sources = [];

  const chromiumRoots =
    process.platform === "darwin"
      ? [
          { browser: "Chrome", root: path.join(home, "Library", "Application Support", "Google", "Chrome") },
          { browser: "Brave", root: path.join(home, "Library", "Application Support", "BraveSoftware", "Brave-Browser") },
          { browser: "Edge", root: path.join(home, "Library", "Application Support", "Microsoft Edge") },
          { browser: "Arc", root: path.join(home, "Library", "Application Support", "Arc", "User Data") },
          { browser: "Chromium", root: path.join(home, "Library", "Application Support", "Chromium") },
          { browser: "Vivaldi", root: path.join(home, "Library", "Application Support", "Vivaldi") },
        ]
      : [
          { browser: "Chrome", root: path.join(home, ".config", "google-chrome") },
          { browser: "Brave", root: path.join(home, ".config", "BraveSoftware", "Brave-Browser") },
          { browser: "Edge", root: path.join(home, ".config", "microsoft-edge") },
          { browser: "Chromium", root: path.join(home, ".config", "chromium") },
          { browser: "Vivaldi", root: path.join(home, ".config", "vivaldi") },
        ];

  for (const { browser, root } of chromiumRoots) {
    try {
      if (!fs.existsSync(root)) continue;
      for (const entry of fs.readdirSync(root)) {
        if (entry === "Default" || entry.startsWith("Profile ")) {
          const hist = path.join(root, entry, "History");
          if (fs.existsSync(hist)) sources.push({ kind: "chromium", browser, file: hist });
        }
      }
    } catch {}
  }

  // Firefox profiles (macOS & Linux)
  const firefoxRoots =
    process.platform === "darwin"
      ? [path.join(home, "Library", "Application Support", "Firefox", "Profiles")]
      : [path.join(home, ".mozilla", "firefox")];
  for (const root of firefoxRoots) {
    try {
      if (!fs.existsSync(root)) continue;
      for (const entry of fs.readdirSync(root)) {
        const places = path.join(root, entry, "places.sqlite");
        if (fs.existsSync(places)) sources.push({ kind: "firefox", browser: "Firefox", file: places });
      }
    } catch {}
  }

  // Safari (macOS — may require Full Disk Access; errors are ignored gracefully)
  if (process.platform === "darwin") {
    const safariHist = path.join(home, "Library", "Safari", "History.db");
    try {
      if (fs.existsSync(safariHist)) {
        sources.push({ kind: "safari", browser: "Safari", file: safariHist });
      }
    } catch {}
  }

  return sources;
}

function mergeDomainStat(domainStats, domain, visits, lastIso) {
  if (!domain) return;
  const prev = domainStats.get(domain) || { visitCount: 0, lastVisitIso: null };
  prev.visitCount += visits;
  if (lastIso && (!prev.lastVisitIso || lastIso > prev.lastVisitIso)) {
    prev.lastVisitIso = lastIso;
  }
  domainStats.set(domain, prev);
}

/**
 * Reads visit counts and last visit timestamps per registrable domain across installed local browsers
 * (Chrome, Brave, Edge, Arc, Chromium, Vivaldi, Firefox, Safari). Copies each SQLite file to a temp
 * path first so running browsers are never locked.
 */
export function loadBrowserHistoryByDomain({ disabled = false } = {}) {
  const domainStats = new Map();
  if (disabled) {
    return { profilesScanned: 0, browsersScanned: [], historyError: null, domainStats };
  }
  if (!hasSqlite3Cli()) {
    return {
      profilesScanned: 0,
      browsersScanned: [],
      historyError: "sqlite3 CLI not found; skipping browser history triage",
      domainStats,
    };
  }

  const sources = discoverBrowserHistorySources();
  const browsersSet = new Set();
  let profilesScanned = 0;
  let lastError = null;

  for (const src of sources) {
    const tmpCopy = path.join(os.tmpdir(), `pass-rotator-hist-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}.sqlite`);
    try {
      fs.copyFileSync(src.file, tmpCopy);
      let query;
      if (src.kind === "chromium") {
        query = "SELECT url, visit_count, last_visit_time FROM urls WHERE visit_count > 0;";
      } else if (src.kind === "firefox") {
        query = "SELECT url, visit_count, last_visit_date FROM moz_places WHERE visit_count > 0;";
      } else if (src.kind === "safari") {
        query = "SELECT hi.url, hi.visit_count, MAX(hv.visit_time) FROM history_items hi LEFT JOIN history_visits hv ON hi.id = hv.history_item GROUP BY hi.id;";
      } else {
        continue;
      }

      const out = execFileSync("sqlite3", ["-separator", "\t", tmpCopy, query], {
        encoding: "utf8",
        maxBuffer: 50 * 1024 * 1024,
        stdio: ["ignore", "pipe", "pipe"],
      });

      profilesScanned++;
      browsersSet.add(src.browser);

      for (const line of out.split("\n")) {
        if (!line) continue;
        const [url, countStr, timeStr] = line.split("\t");
        const domain = extractRegistrableDomain(url);
        if (!domain) continue;
        const visits = Number(countStr) || 0;
        let lastIso = null;
        if (src.kind === "chromium") lastIso = chromeTimeToIso(timeStr);
        else if (src.kind === "firefox") lastIso = unixUsToIso(timeStr);
        else if (src.kind === "safari") lastIso = safariSecToIso(timeStr);
        mergeDomainStat(domainStats, domain, visits, lastIso);
      }
    } catch (err) {
      lastError = `${src.browser}: ${err.code || "ERR"} ${err.message}`;
    } finally {
      try {
        if (fs.existsSync(tmpCopy)) fs.unlinkSync(tmpCopy);
      } catch {}
    }
  }

  return {
    profilesScanned,
    browsersScanned: Array.from(browsersSet),
    historyError: profilesScanned === 0 ? lastError : null,
    domainStats,
  };
}

/**
 * Fast non-invasive DNS + HTTP reachability check (zero credentials sent).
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
 * Classifies targets in a Vault using optional local browser history + fast DNS/HTTP probes.
 * Writes a secret-free triage report to `<vaultDir>/triage-report.md`.
 */
export async function autoClassifyVault(
  vault,
  { skipProbe = false, disableHistory = false, concurrency = 15 } = {}
) {
  const { profilesScanned, browsersScanned, historyError, domainStats } = loadBrowserHistoryByDomain({
    disabled: disableHistory,
  });
  const hasHistory = profilesScanned > 0;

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
    critical_active: [],
    critical_inactive: [],
    active_non_critical: [],
    abandoned_non_critical: [],
    dead: [],
    protected_strong: [],
    other: [],
  };

  for (const t of targets) {
    const hist = domainStats.get(t.domain) || { visitCount: 0, lastVisitIso: null };
    t.historyVisits = hist.visitCount;
    t.lastVisitIso = hist.lastVisitIso;

    if (t.status === "pending" && isCriticalDomain(t.url, vault.state.extraDenylist || [])) {
      t.status = "protected_critical";
      t.reason = `Critical denylist (${t.host})`;
    }

    const probe = probeCache.get(t.url);
    if (probe) {
      t.probeStatus = probe.reason;
    }

    if (t.status === "protected_strong") {
      t.usage = hist.visitCount > 0 ? "active" : "unknown";
      buckets.protected_strong.push(t);
      continue;
    }

    if (t.status === "protected_critical") {
      t.usage = !hasHistory || hist.visitCount > 0 ? "active" : "abandoned";
      if (t.usage === "active") buckets.critical_active.push(t);
      else buckets.critical_inactive.push(t);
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

    if (!hasHistory) {
      t.usage = "active";
      t.priority = 1;
      buckets.active_non_critical.push(t);
    } else if (hist.visitCount > 0) {
      t.usage = "active";
      t.priority = 1;
      buckets.active_non_critical.push(t);
    } else {
      t.usage = "abandoned";
      t.priority = 2;
      buckets.abandoned_non_critical.push(t);
    }
  }

  vault.saveStatePublic();

  const reportLines = [
    "# Password Rotation — Automatic Triage Report",
    "",
    `Generated: ${new Date().toISOString()} (zero passwords stored in this file)`,
    `- Browser history profiles scanned: ${profilesScanned}${browsersScanned.length ? ` (${browsersScanned.join(", ")})` : ""}`,
    historyError ? `- Browser history note: ${historyError}` : null,
    `- **Active non-critical (priority rotation + password-manager re-import)**: ${buckets.active_non_critical.length}`,
    `- **Abandoned non-critical (0 recent browser visits — rotate or delete)**: ${buckets.abandoned_non_critical.length}`,
    `- **Dead sites detected (DNS/410 — safe to delete from password manager)**: ${buckets.dead.length}`,
    `- **Critical ACTIVE (blocked by denylist — rotate manually)**: ${buckets.critical_active.length}`,
    `- **Critical INACTIVE (check if closed, then purge)**: ${buckets.critical_inactive.length}`,
    `- **Protected strong & unique (untouched)**: ${buckets.protected_strong.length}`,
    "",
  ].filter((l) => l !== null);

  const section = (title, list) => {
    reportLines.push(`## ${title} (${list.length})`, "");
    if (!list.length) {
      reportLines.push("_None._", "");
      return;
    }
    const sorted = [...list].sort((a, b) => (b.historyVisits || 0) - (a.historyVisits || 0) || b.reuseCount - a.reuseCount);
    for (const t of sorted) {
      const vis = t.historyVisits ? `${t.historyVisits} visits, last ${t.lastVisitIso?.slice(0, 10) || "?"}` : "0 visits";
      reportLines.push(`- \`${t.id}\` **${t.domain}** (${t.name}) — ${t.strength}, reused ${t.reuseCount}x · ${vis}${t.probeStatus ? ` · ${t.probeStatus}` : ""}`);
    }
    reportLines.push("");
  };

  section("1. Critical ACTIVE — rotate manually", buckets.critical_active);
  section("2. Critical INACTIVE — verify if closed, then delete", buckets.critical_inactive);
  section("3. Active non-critical — priority autonomous rotation", buckets.active_non_critical);
  section("4. Abandoned non-critical — low-priority rotation or purge", buckets.abandoned_non_critical);
  section("5. Dead sites — safe to delete from password manager", buckets.dead);

  const reportPath = path.join(vault.vaultDir, "triage-report.md");
  fs.writeFileSync(reportPath, reportLines.join("\n"), { mode: 0o600 });

  return {
    reportPath,
    profilesScanned,
    browsersScanned,
    historyError,
    counts: {
      criticalActive: buckets.critical_active.length,
      criticalInactive: buckets.critical_inactive.length,
      activeNonCritical: buckets.active_non_critical.length,
      abandonedNonCritical: buckets.abandoned_non_critical.length,
      dead: buckets.dead.length,
      protectedStrong: buckets.protected_strong.length,
    },
  };
}
