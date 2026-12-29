#!/usr/bin/env node
/**
 * Minimal, OS-agnostic setup & preflight CLI for pass-rotator-mcp.
 *
 * Examples:
 *   node src/cli-setup.mjs --check
 *   node src/cli-setup.mjs --extra-deny "mybank.com,tax.gov,company.okta.com"
 *   node src/cli-setup.mjs --install-browser
 */
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { DEFAULT_VAULT_DIR, configFilePath, loadConfig, saveConfig } from "./config.mjs";
import { KeyProvider } from "./crypto.mjs";
import { launchChromium } from "./browser-pool.mjs";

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
  node src/cli-setup.mjs --extra-deny "bank.example,gov.example" [--locale en-US] [--timezone UTC]
  node src/cli-setup.mjs --install-browser`);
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

const isMutating =
  args["extra-deny"] !== undefined ||
  Boolean(args.locale) ||
  Boolean(args.timezone) ||
  Boolean(args.complete);

let cfg = loadConfig(vaultDir);
if (isMutating) {
  const patch = { configured: true, setupCompletedAt: cfg.setupCompletedAt || new Date().toISOString() };
  if (args["extra-deny"] !== undefined) {
    patch.extraDenylist = String(args["extra-deny"])
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
  }
  if (args.locale) patch.locale = String(args.locale).trim();
  if (args.timezone) patch.timezone = String(args.timezone).trim();
  cfg = saveConfig(vaultDir, patch);
}

let browserAvailable = false;
let browserError = null;
try {
  const b = await launchChromium();
  await b.close();
  browserAvailable = true;
} catch (err) {
  browserError = err?.message || String(err);
}

const nodeMajor = Number(process.versions.node.split(".")[0]);
const keyProvider = new KeyProvider({ vaultDir });
const hasStateFile = fs.existsSync(path.join(path.resolve(vaultDir), "state.json.enc"));

console.log(
  JSON.stringify(
    {
      ready: nodeMajor >= 22 && browserAvailable && Boolean(cfg.configured),
      nodeVersion: process.versions.node,
      nodeOk: nodeMajor >= 22,
      vaultDir: path.resolve(vaultDir),
      configPath: configFilePath(vaultDir),
      hasVault: hasStateFile,
      browserAvailable,
      browserInstalledNow,
      browserError,
      keyStorage: keyProvider.backend,
      config: cfg,
    },
    null,
    2
  )
);
