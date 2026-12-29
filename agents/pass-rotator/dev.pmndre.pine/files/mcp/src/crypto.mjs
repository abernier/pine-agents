import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { DEFAULT_VAULT_DIR } from "./config.mjs";

const KEYCHAIN_SERVICE = process.env.PASS_ROTATOR_KEYCHAIN_SERVICE || "dev.pass-rotator.vault-key";
const KEYCHAIN_ACCOUNT = "master-aes-256";

/**
 * Cross-platform 256-bit AES-GCM vault master key manager:
 * - macOS: stored in Login Keychain via `/usr/bin/security`, optionally gated once per process
 *   by a locally-compiled Touch ID helper (`<vaultDir>/bin/touchid-auth`) when Touch ID is enabled.
 * - Linux: tries `secret-tool` (GNOME Keyring / KWallet / libsecret); falls back to a strict
 *   `chmod 600` local keyfile (`<vaultDir>/.master.key`) when no keyring daemon is available.
 * - Other platforms: strict `chmod 600` local keyfile (`<vaultDir>/.master.key`).
 * - Automated tests only: `PASS_ROTATOR_TEST_KEY` (64 hex chars) isolates tests from host keyrings.
 */
export class KeyProvider {
  constructor({
    vaultDir = DEFAULT_VAULT_DIR,
    requireTouchId = process.env.PASS_ROTATOR_TOUCHID === "1" && process.platform === "darwin",
  } = {}) {
    this.vaultDir = path.resolve(vaultDir);
    this.requireTouchId = Boolean(requireTouchId && process.platform === "darwin");
    this.touchIdBin = path.join(this.vaultDir, "bin", "touchid-auth");
    this.keyFilePath = path.join(this.vaultDir, ".master.key");
    this.cachedKey = null;
    this.backend = this.detectBackend();
  }

  detectBackend() {
    if (process.env.PASS_ROTATOR_TEST_KEY) return "test-env";
    if (process.platform === "darwin" && fs.existsSync("/usr/bin/security")) {
      return this.requireTouchId && fs.existsSync(this.touchIdBin) ? "macos-keychain+touchid" : "macos-keychain";
    }
    if (process.platform === "linux") {
      try {
        execFileSync("which", ["secret-tool"], { stdio: ["ignore", "pipe", "ignore"] });
        return "linux-secret-tool";
      } catch {
        return "local-keyfile";
      }
    }
    return "local-keyfile";
  }

  getKey(reason = "Unlock encrypted pass-rotator vault") {
    if (this.cachedKey) return this.cachedKey;

    if (process.env.PASS_ROTATOR_TEST_KEY) {
      const buf = Buffer.from(process.env.PASS_ROTATOR_TEST_KEY, "hex");
      if (buf.length !== 32) throw new Error("PASS_ROTATOR_TEST_KEY must be 64 hex chars (32 bytes)");
      this.cachedKey = buf;
      return this.cachedKey;
    }

    if (this.requireTouchId && fs.existsSync(this.touchIdBin)) {
      try {
        execFileSync(this.touchIdBin, [reason], { stdio: ["ignore", "pipe", "pipe"], timeout: 60000 });
      } catch (err) {
        const stderr = err?.stderr ? String(err.stderr).trim() : err.message;
        throw new Error(`Touch ID authentication cancelled or failed (${stderr})`);
      }
    }

    let hex = null;
    if (process.platform === "darwin" && fs.existsSync("/usr/bin/security")) {
      hex = this.#getOrCreateMacKeychainHex();
      this.backend = this.requireTouchId && fs.existsSync(this.touchIdBin) ? "macos-keychain+touchid" : "macos-keychain";
    } else if (process.platform === "linux") {
      hex = this.#tryLinuxSecretToolHex();
      if (hex) {
        this.backend = "linux-secret-tool";
      } else {
        hex = this.#getOrCreateLocalKeyfileHex();
        this.backend = "local-keyfile";
      }
    } else {
      hex = this.#getOrCreateLocalKeyfileHex();
      this.backend = "local-keyfile";
    }

    const keyBuf = Buffer.from(hex, "hex");
    if (keyBuf.length !== 32) {
      throw new Error(`Invalid master key length from backend ${this.backend}`);
    }
    this.cachedKey = keyBuf;
    return this.cachedKey;
  }

  #getOrCreateMacKeychainHex() {
    try {
      const existing = execFileSync(
        "/usr/bin/security",
        ["find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", KEYCHAIN_ACCOUNT, "-w"],
        { stdio: ["ignore", "pipe", "pipe"], encoding: "utf8" }
      ).trim();
      if (/^[0-9a-f]{64}$/i.test(existing)) return existing;
    } catch {
      // Not found yet
    }

    const freshHex = crypto.randomBytes(32).toString("hex");
    execFileSync(
      "/usr/bin/security",
      [
        "add-generic-password",
        "-U",
        "-s",
        KEYCHAIN_SERVICE,
        "-a",
        KEYCHAIN_ACCOUNT,
        "-l",
        "Pass Rotator Vault Master Key",
        "-w",
        freshHex,
      ],
      { stdio: ["ignore", "pipe", "pipe"] }
    );
    return freshHex;
  }

  #tryLinuxSecretToolHex() {
    try {
      const existing = execFileSync(
        "secret-tool",
        ["lookup", "service", KEYCHAIN_SERVICE, "account", KEYCHAIN_ACCOUNT],
        { stdio: ["ignore", "pipe", "pipe"], encoding: "utf8" }
      ).trim();
      if (/^[0-9a-f]{64}$/i.test(existing)) return existing;
    } catch {
      // Might not exist yet or keyring might not be running
    }

    try {
      const freshHex = crypto.randomBytes(32).toString("hex");
      execFileSync(
        "secret-tool",
        ["store", "--label=Pass Rotator Vault Master Key", "service", KEYCHAIN_SERVICE, "account", KEYCHAIN_ACCOUNT],
        { input: `${freshHex}\n`, stdio: ["pipe", "pipe", "pipe"], encoding: "utf8" }
      );
      return freshHex;
    } catch {
      return null;
    }
  }

  #getOrCreateLocalKeyfileHex() {
    fs.mkdirSync(this.vaultDir, { recursive: true, mode: 0o700 });
    if (fs.existsSync(this.keyFilePath)) {
      const existing = fs.readFileSync(this.keyFilePath, "utf8").trim();
      if (/^[0-9a-f]{64}$/i.test(existing)) return existing;
    }
    const freshHex = crypto.randomBytes(32).toString("hex");
    fs.writeFileSync(this.keyFilePath, `${freshHex}\n`, { mode: 0o600 });
    try {
      fs.chmodSync(this.keyFilePath, 0o600);
    } catch {}
    return freshHex;
  }
}

/**
 * Encrypts UTF-8 string into compact authenticated envelope: "v1:<iv_b64>:<tag_b64>:<ct_b64>"
 */
export function encryptString(plaintext, keyBuf) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", keyBuf, iv);
  const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `v1:${iv.toString("base64")}:${tag.toString("base64")}:${ct.toString("base64")}`;
}

export function decryptString(envelope, keyBuf) {
  const trimmed = String(envelope || "").trim();
  if (!trimmed.startsWith("v1:")) {
    throw new Error("Unrecognized encrypted envelope format");
  }
  const parts = trimmed.split(":");
  if (parts.length !== 4) {
    throw new Error("Malformed encrypted envelope");
  }
  const iv = Buffer.from(parts[1], "base64");
  const tag = Buffer.from(parts[2], "base64");
  const ct = Buffer.from(parts[3], "base64");
  const decipher = crypto.createDecipheriv("aes-256-gcm", keyBuf, iv);
  decipher.setAuthTag(tag);
  const plain = Buffer.concat([decipher.update(ct), decipher.final()]);
  return plain.toString("utf8");
}

/**
 * Overwrites a temporary plaintext file with random bytes before unlinking it.
 */
export function shredFile(filePath) {
  if (!fs.existsSync(filePath)) return false;
  try {
    const st = fs.statSync(filePath);
    if (st.size > 0) {
      const fd = fs.openSync(filePath, "r+");
      try {
        const noise = crypto.randomBytes(Math.min(st.size, 1024 * 1024));
        let remaining = st.size;
        let offset = 0;
        while (remaining > 0) {
          const chunk = remaining >= noise.length ? noise : noise.subarray(0, remaining);
          fs.writeSync(fd, chunk, 0, chunk.length, offset);
          offset += chunk.length;
          remaining -= chunk.length;
        }
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
    }
  } catch {}
  fs.unlinkSync(filePath);
  return true;
}
