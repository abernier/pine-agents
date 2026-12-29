import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";
import {
  assessPasswordStrength,
  extractHost,
  extractOrigin,
  extractRegistrableDomain,
  generateStrongPassword,
  hashSecret,
  isCriticalDomain,
  isLocalhostUrl,
} from "./policy.mjs";
import { KeyProvider, decryptString, encryptString, shredFile } from "./crypto.mjs";
import { DEFAULT_VAULT_DIR, loadConfig } from "./config.mjs";
import {
  SUPPORTED_FORMATS,
  formatPasswordManagerCsv,
  parseCsv,
  parsePasswordManagerCsv,
} from "./formats.mjs";

export { DEFAULT_VAULT_DIR, parseCsv };

function writeFileAtomic(filePath, content, mode = 0o600) {
  const tmpPath = `${filePath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
  const fd = fs.openSync(tmpPath, "w", mode);
  try {
    fs.writeSync(fd, content, 0, "utf8");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmpPath, filePath);
  try {
    fs.chmodSync(filePath, mode);
  } catch {}
}

function appendEncryptedWalLine(walPath, entry, keyBuf) {
  const plain = JSON.stringify({ ts: new Date().toISOString(), ...entry });
  const line = `${encryptString(plain, keyBuf)}\n`;
  const fd = fs.openSync(walPath, "a", 0o600);
  try {
    fs.writeSync(fd, line, null, "utf8");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  try {
    fs.chmodSync(walPath, 0o600);
  } catch {}
}

export class Vault {
  constructor(vaultDir = DEFAULT_VAULT_DIR, options = {}) {
    this.vaultDir = path.resolve(vaultDir);
    fs.mkdirSync(this.vaultDir, { recursive: true, mode: 0o700 });
    try {
      fs.chmodSync(this.vaultDir, 0o700);
    } catch {}
    const cfg = loadConfig(this.vaultDir);
    this.statePath = path.join(this.vaultDir, "state.json.enc");
    this.walPath = path.join(this.vaultDir, "vault-history.jsonl.enc");
    this.lockPath = path.join(this.vaultDir, ".state.lock");
    this.keyProvider = new KeyProvider({
      vaultDir: this.vaultDir,
      requireTouchId: options.requireTouchId ?? cfg.touchId,
    });
    this.lastMtimeMs = 0;
    this._state = null; // Loaded lazily on first secret operation
  }

  get isUnlocked() {
    return this._state !== null && this.keyProvider.cachedKey !== null;
  }

  get hasStateFile() {
    return fs.existsSync(this.statePath);
  }

  get state() {
    return this.#ensureLoaded();
  }

  #key(reason) {
    return this.keyProvider.getKey(reason);
  }

  #ensureLoaded(reason) {
    if (this._state === null) {
      const k = this.#key(reason);
      this._state = this.#loadOrInit(k);
    } else {
      this.#reloadIfChanged();
    }
    return this._state;
  }

  #withLock(fn) {
    const start = Date.now();
    let fd = null;
    while (fd === null) {
      try {
        fd = fs.openSync(this.lockPath, "wx", 0o600);
      } catch (err) {
        if (err.code !== "EEXIST") throw err;
        try {
          const st = fs.statSync(this.lockPath);
          if (Date.now() - st.mtimeMs > 10000) {
            fs.unlinkSync(this.lockPath);
            continue;
          }
        } catch {}
        if (Date.now() - start > 5000) {
          throw new Error("Timed out waiting for vault lock");
        }
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
      }
    }
    try {
      this.#ensureLoaded();
      return fn();
    } finally {
      try {
        fs.closeSync(fd);
      } catch {}
      try {
        fs.unlinkSync(this.lockPath);
      } catch {}
    }
  }

  #reloadIfChanged() {
    if (!this.keyProvider.cachedKey) return;
    try {
      const st = fs.statSync(this.statePath);
      if (st.mtimeMs > this.lastMtimeMs) {
        const enc = fs.readFileSync(this.statePath, "utf8");
        this._state = JSON.parse(decryptString(enc, this.keyProvider.cachedKey));
        this.lastMtimeMs = st.mtimeMs;
      }
    } catch {}
  }

  #loadOrInit(keyBuf) {
    if (fs.existsSync(this.statePath)) {
      const st = fs.statSync(this.statePath);
      this.lastMtimeMs = st.mtimeMs;
      const enc = fs.readFileSync(this.statePath, "utf8");
      return JSON.parse(decryptString(enc, keyBuf));
    }
    const cfg = loadConfig(this.vaultDir);
    const init = {
      version: 2,
      encrypted: true,
      sourceFormat: cfg.passwordManager !== "auto" ? cfg.passwordManager : "chrome",
      createdAt: new Date().toISOString(),
      allowLocalhost: false,
      extraDenylist: cfg.extraDenylist || [],
      targets: {},
    };
    writeFileAtomic(this.statePath, encryptString(JSON.stringify(init), keyBuf), 0o600);
    this.lastMtimeMs = fs.statSync(this.statePath).mtimeMs;
    return init;
  }

  saveStatePublic() {
    this.#saveState();
  }

  #saveState() {
    const k = this.#key();
    const stObj = this.#ensureLoaded();
    stObj.updatedAt = new Date().toISOString();
    writeFileAtomic(this.statePath, encryptString(JSON.stringify(stObj), k), 0o600);
    try {
      this.lastMtimeMs = fs.statSync(this.statePath).mtimeMs;
    } catch {}
  }

  /**
   * Reads & decrypts WAL entries (owner recovery CLI & automated tests).
   */
  readWalEntries() {
    if (!fs.existsSync(this.walPath)) return [];
    const k = this.#key("Read encrypted pass-rotator WAL history");
    const raw = fs.readFileSync(this.walPath, "utf8").trim();
    if (!raw) return [];
    return raw.split("\n").map((line) => JSON.parse(decryptString(line, k)));
  }

  getAllSecretStrings() {
    if (!this.isUnlocked) return new Set();
    const out = new Set();
    for (const t of Object.values(this.state.targets)) {
      if (t.oldPassword) out.add(t.oldPassword);
      if (t.candidatePassword) out.add(t.candidatePassword);
      if (t.verifiedPassword) out.add(t.verifiedPassword);
      if (Array.isArray(t.candidateHistory)) {
        for (const pw of t.candidateHistory) {
          if (pw) out.add(pw);
        }
      }
    }
    return out;
  }

  /**
   * Imports any supported password-manager CSV export into the AES-256-GCM vault,
   * writes an encrypted chmod-400 immutable backup, and shreds the source CSV by default.
   */
  importCsv(csvPath, options = {}) {
    const absCsv = path.resolve(csvPath);
    if (!fs.existsSync(absCsv)) {
      throw new Error(`CSV file not found: ${absCsv}`);
    }
    const k = this.#key("Unlock pass-rotator to import password CSV");
    this.#ensureLoaded();

    const cfg = loadConfig(this.vaultDir);
    const rawCsv = fs.readFileSync(absCsv, "utf8");

    // 1. Encrypted immutable backup of original CSV (chmod 400)
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    const backupPath = path.join(this.vaultDir, `original-export-${stamp}.csv.enc`);
    writeFileAtomic(backupPath, encryptString(rawCsv, k), 0o400);

    const requestedFormat = options.format || (cfg.passwordManager && cfg.passwordManager !== "auto" ? cfg.passwordManager : "auto");
    const { format: detectedFormat, records: rows } = parsePasswordManagerCsv(rawCsv, requestedFormat);

    const allowLocalhost = Boolean(options.allowLocalhost);
    const allowlistDomains =
      Array.isArray(options.allowlistDomains) && options.allowlistDomains.length
        ? new Set(options.allowlistDomains.map((d) => d.toLowerCase().trim()).filter(Boolean))
        : null;
    const cliExtra = Array.isArray(options.extraDenylist) ? options.extraDenylist : [];
    const extraDenylist = Array.from(new Set([...(cfg.extraDenylist || []), ...cliExtra]));
    const onlyReusedOrWeak = options.onlyReusedOrWeak !== false;
    const resetExisting = Boolean(options.reset);

    if (resetExisting) {
      this._state.targets = {};
    }
    this._state.sourceFormat = detectedFormat;
    this._state.allowLocalhost = allowLocalhost;
    this._state.extraDenylist = extraDenylist;

    const hashCounts = new Map();
    for (const r of rows) {
      if (!r.password) continue;
      const h = hashSecret(r.password);
      hashCounts.set(h, (hashCounts.get(h) || 0) + 1);
    }

    const summary = {
      backupPath,
      encrypted: true,
      detectedFormat,
      sourceCsvShredded: false,
      totalRows: rows.length,
      pending: 0,
      protectedCritical: 0,
      protectedStrongUnique: 0,
      excludedNotInAllowlist: 0,
      skippedInvalid: 0,
    };

    let idx = Object.keys(this._state.targets).length;
    for (const r of rows) {
      const url = (r.url || "").trim();
      const username = (r.username || "").trim();
      const password = r.password || "";
      const name = (r.name || "").trim() || extractHost(url) || "unknown";

      if (!url || !password) {
        summary.skippedInvalid++;
        continue;
      }

      const domain = extractRegistrableDomain(url);
      const host = extractHost(url);
      if (!domain || (isLocalhostUrl(url) && !allowLocalhost)) {
        summary.skippedInvalid++;
        continue;
      }

      const dedupKey = `${extractOrigin(url)}|${username.toLowerCase()}`;
      const existing = Object.values(this._state.targets).find((t) => t.dedupKey === dedupKey);
      if (existing && !resetExisting) {
        continue;
      }

      const id = `t${String(++idx).padStart(4, "0")}`;
      const reuseCount = hashCounts.get(hashSecret(password)) || 1;
      const strength = assessPasswordStrength(password);
      const critical = isCriticalDomain(url, extraDenylist);

      let status = "pending";
      let reason = "";

      if (critical) {
        status = "protected_critical";
        reason = `Critical denylist (${host})`;
        summary.protectedCritical++;
      } else if (allowlistDomains && !allowlistDomains.has(domain) && !allowlistDomains.has(host)) {
        status = "excluded_allowlist";
        reason = "Not in explicit allowlist";
        summary.excludedNotInAllowlist++;
      } else if (onlyReusedOrWeak && !allowlistDomains && strength === "strong" && reuseCount === 1) {
        status = "protected_strong";
        reason = "Strong unique password (protected as likely recent/safe)";
        summary.protectedStrongUnique++;
      } else {
        summary.pending++;
      }

      this._state.targets[id] = {
        id,
        dedupKey,
        name,
        url,
        domain,
        host,
        username,
        note: r.note || "",
        oldPassword: password,
        candidatePassword: null,
        candidateHistory: [],
        verifiedPassword: null,
        reuseCount,
        strength,
        status,
        reason,
        workerId: null,
        attempts: 0,
        submittedAt: null,
        verifiedAt: null,
        updatedAt: new Date().toISOString(),
      };

      appendEncryptedWalLine(
        this.walPath,
        {
          event: "imported",
          targetId: id,
          domain,
          url,
          username,
          oldPassword: password,
          status,
          reason,
        },
        k
      );
    }

    this.#saveState();

    // Auto-shred plaintext source CSV by default so zero plaintext stays on disk
    if (options.shredSource !== false) {
      summary.sourceCsvShredded = shredFile(absCsv);
    }

    return summary;
  }

  getSafeSummaryIfUnlocked() {
    if (!this.isUnlocked) {
      return { locked: true, encrypted: true, hasVault: this.hasStateFile, total: 0, counts: {} };
    }
    return this.getSafeSummary();
  }

  getSafeSummary() {
    const st = this.#ensureLoaded();
    const counts = {};
    for (const t of Object.values(st.targets)) {
      counts[t.status] = (counts[t.status] || 0) + 1;
    }
    return {
      locked: false,
      encrypted: true,
      sourceFormat: st.sourceFormat || "chrome",
      total: Object.keys(st.targets).length,
      counts,
      allowLocalhost: Boolean(st.allowLocalhost),
      rotatedReadyForExport: counts.rotated || 0,
    };
  }

  toSafeTarget(t) {
    return {
      id: t.id,
      name: t.name,
      domain: t.domain,
      loginUrl: t.url,
      wellKnownChangeUrl: `${extractOrigin(t.url)}/.well-known/change-password`,
      status: t.status,
      reason: t.reason || "",
      strength: t.strength,
      reuseCount: t.reuseCount,
      usage: t.usage || "unclassified",
      priority: t.priority ?? 2,
      historyVisits: t.historyVisits ?? null,
      lastVisitIso: t.lastVisitIso ?? null,
      attempts: t.attempts,
      workerId: t.workerId,
      hasCandidate: Boolean(t.candidatePassword),
      updatedAt: t.updatedAt,
    };
  }

  listSafeTargetsIfUnlocked({ status, limit = 50 } = {}) {
    if (!this.isUnlocked) return [];
    return this.listSafeTargets({ status, limit });
  }

  listSafeTargets({ status, limit = 50 } = {}) {
    const st = this.#ensureLoaded();
    let items = Object.values(st.targets);
    if (status) {
      items = items.filter((t) => t.status === status);
    }
    return items.slice(0, limit).map((t) => this.toSafeTarget(t));
  }

  getTargetInternal(targetId) {
    const st = this.#ensureLoaded();
    const t = st.targets[targetId];
    if (!t) throw new Error(`Unknown targetId: ${targetId}`);
    return t;
  }

  claimTarget({ targetId, workerId = "w1" } = {}) {
    return this.#withLock(() => {
      const k = this.#key();
      let t;
      if (targetId) {
        t = this.getTargetInternal(targetId);
        if (t.status === "protected_critical" || t.status === "protected_strong" || t.status === "excluded_allowlist") {
          throw new Error(`Target ${targetId} (${t.domain}) is protected (${t.status}: ${t.reason})`);
        }
        if (t.status === "in_progress" && t.workerId && t.workerId !== workerId) {
          throw new Error(`Target ${targetId} is already claimed by worker ${t.workerId}`);
        }
        if (t.status === "rotated") {
          throw new Error(`Target ${targetId} is already rotated and verified`);
        }
      } else {
        const pending = Object.values(this._state.targets)
          .filter((x) => x.status === "pending")
          .sort((a, b) => (a.priority ?? 2) - (b.priority ?? 2));
        t = pending[0];
        if (!t) return null;
      }

      if (isCriticalDomain(t.url, this._state.extraDenylist)) {
        t.status = "protected_critical";
        t.reason = "Blocked by critical denylist";
        this.#saveState();
        throw new Error(`Target ${t.id} (${t.domain}) blocked by critical denylist`);
      }

      t.status = "in_progress";
      t.workerId = workerId;
      t.attempts = (t.attempts || 0) + 1;
      t.updatedAt = new Date().toISOString();
      this.#saveState();

      appendEncryptedWalLine(
        this.walPath,
        {
          event: "claimed",
          targetId: t.id,
          domain: t.domain,
          workerId,
          attempt: t.attempts,
        },
        k
      );

      return this.toSafeTarget(t);
    });
  }

  ensureCandidatePasswordInternal(targetId, constraints = null) {
    return this.#withLock(() => {
      const k = this.#key();
      const t = this.getTargetInternal(targetId);
      if (!t.candidatePassword || constraints) {
        const nextPw = generateStrongPassword(constraints || {});
        t.candidatePassword = nextPw;
        if (!Array.isArray(t.candidateHistory)) t.candidateHistory = [];
        t.candidateHistory.push(nextPw);
        t.updatedAt = new Date().toISOString();

        // CRITICAL SAFEGUARD: Encrypt + fsync to append-only WAL BEFORE any browser fill/submit
        const prevSecret = t.oldPassword;
        appendEncryptedWalLine(
          this.walPath,
          {
            event: "candidate_generated",
            targetId: t.id,
            domain: t.domain,
            url: t.url,
            username: t.username,
            oldPassword: prevSecret,
            candidatePassword: nextPw,
            candidateIndex: t.candidateHistory.length,
            constraints: constraints || null,
          },
          k
        );
        this.#saveState();
      }
      return t.candidatePassword;
    });
  }

  markSubmitted(targetId, note = "") {
    return this.#withLock(() => {
      const k = this.#key();
      const t = this.getTargetInternal(targetId);
      if (!t.candidatePassword) {
        throw new Error(`Cannot mark_submitted for ${targetId}: no candidate password was generated/filled yet`);
      }
      t.submittedAt = new Date().toISOString();
      t.status = "submitted";
      t.reason = note || "Submitted; awaiting re-login verification";
      t.updatedAt = t.submittedAt;

      const prevSecret = t.oldPassword;
      const candSecret = t.candidatePassword;
      appendEncryptedWalLine(
        this.walPath,
        {
          event: "submitted",
          targetId: t.id,
          domain: t.domain,
          url: t.url,
          username: t.username,
          oldPassword: prevSecret,
          candidatePassword: candSecret,
          note,
        },
        k
      );
      this.#saveState();
      return this.toSafeTarget(t);
    });
  }

  markVerified(targetId, note = "") {
    return this.#withLock(() => {
      const k = this.#key();
      const t = this.getTargetInternal(targetId);
      if (!t.candidatePassword) {
        throw new Error(`Cannot mark_verified for ${targetId}: no candidate password exists`);
      }
      const ver = t.candidatePassword;
      const prev = t.oldPassword;
      t.verifiedPassword = ver;
      t.verifiedAt = new Date().toISOString();
      t.status = "rotated";
      t.workerId = null;
      t.reason = note || "Verified by fresh re-login";
      t.updatedAt = t.verifiedAt;

      appendEncryptedWalLine(
        this.walPath,
        {
          event: "verified",
          targetId: t.id,
          domain: t.domain,
          url: t.url,
          username: t.username,
          oldPassword: prev,
          verifiedPassword: ver,
          note,
        },
        k
      );
      this.#saveState();
      return this.toSafeTarget(t);
    });
  }

  markStatus(targetId, status, reason = "") {
    return this.#withLock(() => {
      const k = this.#key();
      const allowed = new Set(["need_human", "uncertain", "dead", "invalid_creds", "passwordless", "skip", "pending"]);
      if (!allowed.has(status)) {
        throw new Error(`Invalid status "${status}". Allowed: ${Array.from(allowed).join(", ")}`);
      }
      const t = this.getTargetInternal(targetId);
      const finalStatus = t.submittedAt && status !== "need_human" && status !== "uncertain" ? "uncertain" : status;
      t.status = finalStatus;
      t.workerId = null;
      t.reason = reason || "";
      t.updatedAt = new Date().toISOString();

      const prevSecret = t.oldPassword;
      const candSecret = t.candidatePassword;
      appendEncryptedWalLine(
        this.walPath,
        {
          event: "status_changed",
          targetId: t.id,
          domain: t.domain,
          url: t.url,
          username: t.username,
          oldPassword: prevSecret,
          candidatePassword: candSecret,
          status: finalStatus,
          reason: t.reason,
        },
        k
      );
      this.#saveState();
      return this.toSafeTarget(t);
    });
  }

  reapplyCriticalDenylist({ allowUnlock = false, extraDenylist = null } = {}) {
    return this.#withLock(() => {
      if (Array.isArray(extraDenylist)) {
        this._state.extraDenylist = extraDenylist;
      }
      let moved = 0;
      let unlockedPending = 0;
      let unlockedStrong = 0;
      for (const t of Object.values(this._state.targets)) {
        const isCrit = isCriticalDomain(t.url, this._state.extraDenylist);
        if (t.status === "pending" && isCrit) {
          t.status = "protected_critical";
          t.reason = "Blocked by updated critical denylist";
          t.updatedAt = new Date().toISOString();
          moved++;
        } else if (allowUnlock && t.status === "protected_critical" && !isCrit) {
          const isStrongUnique = t.strength === "strong" && (t.reuseCount || 1) <= 1;
          if (isStrongUnique) {
            t.status = "protected_strong";
            t.reason = "Strong unique password (unlocked from critical denylist)";
            unlockedStrong++;
          } else {
            t.status = "pending";
            t.reason = "Unlocked by owner policy update";
            unlockedPending++;
          }
          t.updatedAt = new Date().toISOString();
        }
      }
      if (moved > 0 || unlockedPending > 0 || unlockedStrong > 0) this.#saveState();
      return { moved, unlockedPending, unlockedStrong, summary: this.getSafeSummary() };
    });
  }

  /**
   * Exports rotated passwords ON DEMAND to a temporary file (chmod 600) in the user's
   * password manager native CSV format, so NO plaintext CSV ever persists inside ~/.pass-rotator/.
   */
  exportToTempCsv({ includeAbandoned = false, outDir = os.tmpdir(), format = null } = {}) {
    const st = this.#ensureLoaded("Temporarily export rotated passwords CSV for password-manager re-import");
    const targetFormat = format && SUPPORTED_FORMATS[format] ? format : st.sourceFormat || "chrome";
    const allRotated = Object.values(st.targets).filter((t) => t.status === "rotated" && t.verifiedPassword);
    const chosen = includeAbandoned ? allRotated : allRotated.filter((t) => t.usage !== "abandoned");

    if (!chosen.length) {
      return { exportedCount: 0, format: targetFormat, csvPath: null };
    }

    const records = chosen.map((t) => {
      const secret = t.verifiedPassword;
      return {
        name: t.name,
        url: t.url,
        username: t.username,
        password: secret,
        note: `Rotated ${t.verifiedAt}`,
      };
    });

    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    const csvPath = path.join(outDir, `pass-rotator-export-${targetFormat}-${stamp}.csv`);
    writeFileAtomic(csvPath, formatPasswordManagerCsv(records, targetFormat), 0o600);
    return {
      exportedCount: records.length,
      format: targetFormat,
      importHint: SUPPORTED_FORMATS[targetFormat]?.importHint || SUPPORTED_FORMATS.generic.importHint,
      csvPath,
    };
  }
}

export function shredTempExports(dir = os.tmpdir()) {
  let count = 0;
  if (!fs.existsSync(dir)) return 0;
  for (const name of fs.readdirSync(dir)) {
    if (name.startsWith("pass-rotator-export-") && name.endsWith(".csv")) {
      if (shredFile(path.join(dir, name))) count++;
    }
  }
  return count;
}
