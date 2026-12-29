import fs from "node:fs";
import path from "node:path";
import os from "node:os";

export const DEFAULT_VAULT_DIR = process.env.PASS_ROTATOR_VAULT_DIR || path.join(os.homedir(), ".pass-rotator");

export function getDefaultTimezone() {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
}

export function defaultConfig() {
  return {
    version: 1,
    configured: false,
    passwordManager: "auto",
    extraDenylist: [],
    locale: process.env.PASS_ROTATOR_LOCALE || "en-US",
    timezone: process.env.PASS_ROTATOR_TIMEZONE || getDefaultTimezone(),
    useBrowserHistory: true,
    otpMode: "board",
    touchId: process.env.PASS_ROTATOR_TOUCHID === "1",
    dashboardPort: Number(process.env.PASS_ROTATOR_DASHBOARD_PORT || 18765),
    setupCompletedAt: null,
  };
}

export function configFilePath(vaultDir = DEFAULT_VAULT_DIR) {
  return path.join(path.resolve(vaultDir), "config.json");
}

export function loadConfig(vaultDir = DEFAULT_VAULT_DIR) {
  const base = defaultConfig();
  const file = configFilePath(vaultDir);
  if (!fs.existsSync(file)) return base;
  try {
    const parsed = JSON.parse(fs.readFileSync(file, "utf8"));
    return {
      ...base,
      ...parsed,
      extraDenylist: Array.isArray(parsed.extraDenylist)
        ? parsed.extraDenylist.map((d) => String(d).toLowerCase().trim()).filter(Boolean)
        : base.extraDenylist,
    };
  } catch {
    return base;
  }
}

export function saveConfig(vaultDir = DEFAULT_VAULT_DIR, patch = {}) {
  const dir = path.resolve(vaultDir);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(dir, 0o700);
  } catch {}
  const current = loadConfig(dir);
  const merged = {
    ...current,
    ...patch,
    extraDenylist: Array.isArray(patch.extraDenylist)
      ? Array.from(new Set(patch.extraDenylist.map((d) => String(d).toLowerCase().trim()).filter(Boolean)))
      : current.extraDenylist,
    updatedAt: new Date().toISOString(),
  };
  const file = configFilePath(dir);
  fs.writeFileSync(file, `${JSON.stringify(merged, null, 2)}\n`, { mode: 0o600 });
  try {
    fs.chmodSync(file, 0o600);
  } catch {}
  return merged;
}
