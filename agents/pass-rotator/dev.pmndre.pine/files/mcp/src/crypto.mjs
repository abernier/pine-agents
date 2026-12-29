import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DEFAULT_VAULT_DIR } from "./config.mjs";

/**
 * Pure Node.js 256-bit AES-GCM vault master key manager (zero OS-specific dependencies):
 * - Uses PASS_ROTATOR_KEY (64 hex chars) when supplied externally (e.g. from a user's OS keychain wrapper or tests).
 * - Otherwise auto-generates and stores a random 256-bit key in `<vaultDir>/.master.key` with strict `chmod 600`.
 */
export class KeyProvider {
  constructor({ vaultDir = DEFAULT_VAULT_DIR } = {}) {
    this.vaultDir = path.resolve(vaultDir);
    this.keyFilePath = path.join(this.vaultDir, ".master.key");
    this.cachedKey = null;
  }

  get backend() {
    return process.env.PASS_ROTATOR_KEY ? "env-key" : "local-keyfile";
  }

  getKey() {
    if (this.cachedKey) return this.cachedKey;

    if (process.env.PASS_ROTATOR_KEY) {
      const buf = Buffer.from(process.env.PASS_ROTATOR_KEY.trim(), "hex");
      if (buf.length !== 32) {
        throw new Error("PASS_ROTATOR_KEY must be 64 hex chars (32 bytes)");
      }
      this.cachedKey = buf;
      return this.cachedKey;
    }

    fs.mkdirSync(this.vaultDir, { recursive: true, mode: 0o700 });
    try {
      fs.chmodSync(this.vaultDir, 0o700);
    } catch {}

    let hex = null;
    if (fs.existsSync(this.keyFilePath)) {
      const existing = fs.readFileSync(this.keyFilePath, "utf8").trim();
      if (/^[0-9a-f]{64}$/i.test(existing)) hex = existing;
    }
    if (!hex) {
      hex = crypto.randomBytes(32).toString("hex");
      fs.writeFileSync(this.keyFilePath, `${hex}\n`, { mode: 0o600 });
      try {
        fs.chmodSync(this.keyFilePath, 0o600);
      } catch {}
    }

    this.cachedKey = Buffer.from(hex, "hex");
    return this.cachedKey;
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
