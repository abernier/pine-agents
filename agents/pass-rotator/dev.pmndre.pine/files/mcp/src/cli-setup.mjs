#!/usr/bin/env node
/**
 * Owner-only setup & preflight CLI for pass-rotator-mcp.
 *
 * Examples:
 *   node src/cli-setup.mjs --check
 *   node src/cli-setup.mjs --password-manager 1password --extra-deny "mybank.com,tax.gov,company.okta.com" --otp-mode board
 *   node src/cli-setup.mjs --touchid                  # macOS optional: compiles native/touchid.swift to ~/.pass-rotator/bin/touchid-auth
 *   node src/cli-setup.mjs --install-browser          # installs Playwright Chromium if no system Chrome/Chromium is found
 */
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { DEFAULT_VAULT_DIR, configFilePath, loadConfig, saveConfig } from "./config.mjs";
import { SUPPORTED_FORMATS } from "./formats.mjs";
import { KeyProvider } from "./crypto.mjs";
import { findChromiumExecutable } from "./browser-pool.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MCP_ROOT = path.resolve(__dirname, "..");

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) {
        args[key] = true;
      } else {
        args[key] = next;
        i++;
      }
    }
  }
  return args;
}

const args = parseArgs(process.argv.slice(2));
const vaultDir = args["vault-dir"] || process.env.PASS_ROTATOR_VAULT_DIR || DEFAULT_VAULT_DIR;

if (args.help) {
  console.log(`pass-rotator setup CLI

Usage:
  node src/cli-setup.mjs --check
  node src/cli-setup.mjs [options]

Options:
  --check                         Print environment & setup readiness JSON
  --password-manager <fmt>        One of: auto, ${Object.keys(SUPPORTED_FORMATS).join(", ")}
  --extra-deny <d1,d2,...>        Comma-separated critical domains (banks, gov/tax, work SSO, personal domains)
  --otp-mode <board|assisted>     How to handle email/SMS OTP & reset links (default: board)
  --locale <locale>               Browser locale (default: en-US)
  --timezone <tz>                 Browser timezone (default: system timezone)
  --no-history                    Disable optional local browser history triage
  --touchid                       macOS only: compile & enable Touch ID unlock helper
  --disable-touchid               Disable Touch ID gating
  --install-browser               Install Playwright bundled Chromium
  --vault-dir <path>              Override vault directory (default: ~/.pass-rotator)
`);
  process.exit(0);
}

let browserInstalledNow = false;
if (args["install-browser"]) {
  execFileSync("npx", ["playwright-core", "install", "chromium"], {
    cwd: MCP_ROOT,
    stdio: "inherit",
  });
  browserInstalledNow = true;
}

let touchIdBuilt = false;
let touchIdError = null;
if (args.touchid) {
  if (process.platform !== "darwin") {
    touchIdError = "Touch ID is only supported on macOS (darwin).";
  } else {
    const swiftSrc = path.join(MCP_ROOT, "native", "touchid.swift");
    const binDir = path.join(path.resolve(vaultDir), "bin");
    const binOut = path.join(binDir, "touchid-auth");
    fs.mkdirSync(binDir, { recursive: true, mode: 0o700 });
    try {
      execFileSync("swiftc", ["-O", swiftSrc, "-o", binOut], { stdio: ["ignore", "pipe", "pipe"] });
      fs.chmodSync(binOut, 0o700);
      touchIdBuilt = true;
    } catch (err) {
      touchIdError = `Failed to compile native/touchid.swift (is Xcode Command Line Tools installed?): ${err.message}`;
    }
  }
}

const isMutating =
  Boolean(args["password-manager"]) ||
  args["extra-deny"] !== undefined ||
  Boolean(args["otp-mode"]) ||
  Boolean(args.locale) ||
  Boolean(args.timezone) ||
  Boolean(args["no-history"]) ||
  Boolean(args.touchid) ||
  Boolean(args["disable-touchid"]) ||
  Boolean(args.complete);

let cfg = loadConfig(vaultDir);
if (isMutating) {
  const patch = { configured: true, setupCompletedAt: cfg.setupCompletedAt || new Date().toISOString() };
  if (args["password-manager"]) {
    const pm = String(args["password-manager"]).toLowerCase().trim();
    if (pm !== "auto" && !SUPPORTED_FORMATS[pm]) {
      console.error(`Unsupported --password-manager "${pm}". Supported: auto, ${Object.keys(SUPPORTED_FORMATS).join(", ")}`);
      process.exit(1);
    }
    patch.passwordManager = pm;
  }
  if (args["extra-deny"] !== undefined) {
    patch.extraDenylist = String(args["extra-deny"])
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
  }
  if (args["otp-mode"]) {
    const mode = String(args["otp-mode"]).toLowerCase().trim();
    if (mode !== "board" && mode !== "assisted") {
      console.error(`Invalid --otp-mode "${mode}". Use "board" or "assisted".`);
      process.exit(1);
    }
    patch.otpMode = mode;
  }
  if (args.locale) patch.locale = String(args.locale).trim();
  if (args.timezone) patch.timezone = String(args.timezone).trim();
  if (args["no-history"]) patch.useBrowserHistory = false;
  if (args.touchid && touchIdBuilt) patch.touchId = true;
  if (args["disable-touchid"]) patch.touchId = false;
  cfg = saveConfig(vaultDir, patch);
}

const nodeMajor = Number(process.versions.node.split(".")[0]);
const browserExecutable = findChromiumExecutable();
const keyProvider = new KeyProvider({ vaultDir, requireTouchId: cfg.touchId });
const hasStateFile = fs.existsSync(path.join(path.resolve(vaultDir), "state.json.enc"));

console.log(
  JSON.stringify(
    {
      ready: nodeMajor >= 22 && Boolean(browserExecutable) && Boolean(cfg.configured),
      nodeVersion: process.versions.node,
      nodeOk: nodeMajor >= 22,
      platform: process.platform,
      vaultDir: path.resolve(vaultDir),
      configPath: configFilePath(vaultDir),
      hasVault: hasStateFile,
      browserExecutable: browserExecutable || null,
      browserAvailable: Boolean(browserExecutable),
      browserInstalledNow,
      keyStorage: keyProvider.backend,
      touchIdBuilt,
      touchIdError,
      supportedFormats: Object.keys(SUPPORTED_FORMATS),
      config: cfg,
    },
    null,
    2
  )
);
