import crypto from "node:crypto";

/**
 * Universal hardcoded critical domains that are NEVER allowed to be auto-rotated.
 * Users add their own banks, government/tax portals, corporate SSO, and personal
 * domains via `extraDenylist` during setup (saved in ~/.pass-rotator/config.json).
 */
export const CRITICAL_DENYLIST = [
  // Core identity & primary email providers
  "google.com",
  "gmail.com",
  "apple.com",
  "icloud.com",
  "microsoft.com",
  "live.com",
  "outlook.com",
  "proton.me",
  "protonmail.com",
  "fastmail.com",
  // Password managers
  "1password.com",
  "bitwarden.com",
  "dashlane.com",
  "lastpass.com",
  "keepersecurity.com",
  "nordpass.com",
  "roboform.com",
  "enpass.io",
  // Mesh VPN / core network identity
  "tailscale.com",
];

export function extractHost(rawUrl) {
  try {
    const u = new URL(rawUrl);
    return u.hostname.toLowerCase();
  } catch {
    return "";
  }
}

export function extractOrigin(rawUrl) {
  try {
    const u = new URL(rawUrl);
    return u.origin.toLowerCase();
  } catch {
    return "";
  }
}

/**
 * Rough registrable domain helper (handles localhost/IPs + common 2-level TLDs).
 */
export function extractRegistrableDomain(rawUrl) {
  const host = extractHost(rawUrl);
  if (!host) return "";
  if (host === "localhost" || /^\d+\.\d+\.\d+\.\d+$/.test(host)) {
    try {
      const u = new URL(rawUrl);
      return u.port ? `${host}:${u.port}` : host;
    } catch {
      return host;
    }
  }
  const parts = host.split(".").filter(Boolean);
  if (parts.length <= 2) return host;
  const lastTwo = parts.slice(-2).join(".");
  const multiTlds = new Set(["co.uk", "gouv.fr", "com.au", "co.jp", "org.uk", "com.br", "co.nz", "co.in", "com.mx"]);
  if (multiTlds.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return lastTwo;
}

export function isLocalhostUrl(rawUrl) {
  const host = extractHost(rawUrl);
  return host === "localhost" || host === "127.0.0.1" || host === "::1";
}

export function isPrivateLanHost(host) {
  if (!host) return false;
  if (host === "0.0.0.0") return true;
  if (host.endsWith(".local") || host.endsWith(".lan") || host.endsWith(".home") || host.endsWith(".ts.net")) return true;
  if (/^192\.168\.\d+\.\d+$/.test(host)) return true;
  if (/^10\.\d+\.\d+\.\d+$/.test(host)) return true;
  if (/^172\.(1[6-9]|2\d|3[01])\.\d+\.\d+$/.test(host)) return true;
  if (/^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+$/.test(host)) return true; // CGNAT / Tailscale
  return false;
}

export function isCriticalDomain(rawUrl, extraDenylist = []) {
  const host = extractHost(rawUrl);
  if (!host) return true; // Fail closed on unparseable URLs
  if (isPrivateLanHost(host)) return true;
  const combined = [...CRITICAL_DENYLIST, ...extraDenylist].map((d) => String(d).toLowerCase().trim()).filter(Boolean);
  for (const denied of combined) {
    if (host === denied || host.endsWith(`.${denied}`) || (!denied.includes(".") && host.includes(denied))) {
      return true;
    }
  }
  return false;
}

export function isAllowedNavigationUrl(targetLoginUrl, candidateUrl, { allowLocalhost = false, extraDenylist = [] } = {}) {
  let parsed;
  try {
    parsed = new URL(candidateUrl);
  } catch {
    return { allowed: false, reason: "Invalid URL" };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { allowed: false, reason: `Disallowed protocol: ${parsed.protocol}` };
  }
  if (isLocalhostUrl(candidateUrl) && !allowLocalhost) {
    return { allowed: false, reason: "Localhost navigation disabled in real mode" };
  }
  if (isCriticalDomain(candidateUrl, extraDenylist)) {
    return { allowed: false, reason: `Domain is on critical denylist: ${parsed.hostname}` };
  }
  const targetDomain = extractRegistrableDomain(targetLoginUrl);
  const candidateDomain = extractRegistrableDomain(candidateUrl);
  if (!targetDomain || candidateDomain !== targetDomain) {
    return {
      allowed: false,
      reason: `Cross-domain navigation blocked (${candidateDomain} !== ${targetDomain})`,
    };
  }
  return { allowed: true };
}

export function hashSecret(secret) {
  return crypto.createHash("sha256").update(String(secret ?? ""), "utf8").digest("hex");
}

export function assessPasswordStrength(password) {
  const pw = String(password ?? "");
  const hasLower = /[a-z]/.test(pw);
  const hasUpper = /[A-Z]/.test(pw);
  const hasDigit = /[0-9]/.test(pw);
  const hasSymbol = /[^a-zA-Z0-9]/.test(pw);
  const classes = [hasLower, hasUpper, hasDigit, hasSymbol].filter(Boolean).length;
  if (pw.length >= 14 && classes >= 4) return "strong";
  if (pw.length >= 16 && classes >= 3) return "strong";
  if (pw.length >= 10 && classes >= 3) return "medium";
  return "weak";
}

/**
 * Cryptographically strong password generator honoring site complexity constraints.
 */
export function generateStrongPassword(opts = {}) {
  const maxLength = Number.isFinite(opts.maxLength) ? Math.max(8, Math.min(64, Math.floor(opts.maxLength))) : 24;
  const minLength = Number.isFinite(opts.minLength) ? Math.max(8, Math.min(maxLength, Math.floor(opts.minLength))) : Math.min(20, maxLength);
  const length = Number.isFinite(opts.length)
    ? Math.max(minLength, Math.min(maxLength, Math.floor(opts.length)))
    : Math.min(20, maxLength);

  const disallowed = new Set(String(opts.disallowedChars ?? "").split(""));
  const filterChars = (str) => str.split("").filter((c) => !disallowed.has(c)).join("");

  const lower = filterChars("abcdefghijkmnopqrstuvwxyz");
  const upper = filterChars("ABCDEFGHJKLMNPQRSTUVWXYZ");
  const digits = filterChars("23456789");
  const defaultSymbols = opts.noSymbols ? "" : filterChars(opts.allowedSymbols || "!@#$%^&*()-_=+[]{}?");

  const pools = [];
  if (opts.requireLower !== false && lower.length) pools.push(lower);
  if (opts.requireUpper !== false && upper.length) pools.push(upper);
  if (opts.requireDigit !== false && digits.length) pools.push(digits);
  if (!opts.noSymbols && opts.requireSymbol !== false && defaultSymbols.length) pools.push(defaultSymbols);

  const allChars = pools.join("");
  if (!allChars.length) {
    throw new Error("No characters left after applying password constraints");
  }

  const pick = (pool) => pool[crypto.randomInt(0, pool.length)];
  const chars = pools.map((p) => pick(p));
  while (chars.length < length) {
    chars.push(pick(allChars));
  }

  // Fisher-Yates shuffle using crypto.randomInt
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

/**
 * Redacts ANY known secret from arbitrary output strings so nothing can leak
 * into MCP responses, LLM context, or transcripts.
 */
export function redactSecrets(input, secretsIterable) {
  if (typeof input !== "string" || !input) return input;
  let out = input;
  const secrets = Array.from(new Set(secretsIterable))
    .filter((s) => typeof s === "string" && s.length >= 4)
    .sort((a, b) => b.length - a.length);

  for (const s of secrets) {
    if (out.includes(s)) {
      out = out.split(s).join("[REDACTED_SECRET]");
    }
    const encoded = encodeURIComponent(s);
    if (encoded !== s && out.includes(encoded)) {
      out = out.split(encoded).join("[REDACTED_SECRET]");
    }
  }
  return out;
}

export function redactDeep(value, secretsIterable) {
  if (typeof value === "string") return redactSecrets(value, secretsIterable);
  if (Array.isArray(value)) return value.map((v) => redactDeep(v, secretsIterable));
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = redactDeep(v, secretsIterable);
    }
    return out;
  }
  return value;
}
