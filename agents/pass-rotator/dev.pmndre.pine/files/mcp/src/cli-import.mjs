#!/usr/bin/env node
/**
 * Owner-only local CLI for the AES-256-GCM encrypted pass-rotator vault.
 *
 * Examples:
 *   node src/cli-import.mjs --csv /tmp/passwords.csv --auto-classify --reset
 *   node src/cli-import.mjs --csv /tmp/1password.csv --format 1password --domains "site1.com,site2.com" --reset
 *   node src/cli-import.mjs --export-tmp [--format bitwarden] [--include-abandoned]
 *   node src/cli-import.mjs --shred-exports
 *   node src/cli-import.mjs --status
 *   node src/cli-import.mjs --reapply-policy [--allow-unlock]
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DEFAULT_VAULT_DIR, loadConfig } from "./config.mjs";
import { SUPPORTED_FORMATS } from "./formats.mjs";
import { Vault, shredTempExports } from "./vault.mjs";
import { autoClassifyVault } from "./classify.mjs";

const __filename = fileURLToPath(import.meta.url);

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
const cfg = loadConfig(vaultDir);

if (args["shred-exports"]) {
  const count = shredTempExports(args["out-dir"] || os.tmpdir());
  console.log(JSON.stringify({ shreddedTempExports: count }, null, 2));
  process.exit(0);
}

const vault = new Vault(vaultDir);

if (args.status) {
  console.log(
    JSON.stringify(
      {
        vaultDir: path.resolve(vaultDir),
        keyStorage: vault.keyProvider.backend,
        ...vault.getSafeSummary(),
        targets: vault.listSafeTargets({ limit: 500 }),
      },
      null,
      2
    )
  );
  process.exit(0);
}

if (args["reapply-policy"]) {
  const res = vault.reapplyCriticalDenylist({
    allowUnlock: Boolean(args["allow-unlock"]),
    extraDenylist: cfg.extraDenylist,
  });
  console.log(JSON.stringify({ vaultDir: path.resolve(vaultDir), ...res }, null, 2));
  process.exit(0);
}

if (args["export-tmp"] || args.export) {
  const res = vault.exportToTempCsv({
    includeAbandoned: Boolean(args["include-abandoned"]),
    outDir: args["out-dir"] || os.tmpdir(),
    format: args.format || null,
  });
  console.log(
    JSON.stringify(
      {
        vaultDir: path.resolve(vaultDir),
        ...res,
        cleanupCommand: `node "${__filename}" --shred-exports`,
      },
      null,
      2
    )
  );
  process.exit(0);
}

if (args.csv) {
  let allowlistDomains = null;
  if (args.domains) {
    allowlistDomains = String(args.domains).split(",").map((s) => s.trim()).filter(Boolean);
  } else if (args["domains-file"]) {
    allowlistDomains = fs
      .readFileSync(args["domains-file"], "utf8")
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => s && !s.startsWith("#"));
  }

  const extraDenylist = args["extra-deny"]
    ? String(args["extra-deny"]).split(",").map((s) => s.trim()).filter(Boolean)
    : [];

  const summary = vault.importCsv(args.csv, {
    format: args.format || "auto",
    allowlistDomains,
    extraDenylist,
    onlyReusedOrWeak: args["all-strengths"] ? false : true,
    allowLocalhost: Boolean(args["allow-localhost"]),
    reset: Boolean(args.reset),
    shredSource: args["keep-csv"] ? false : true,
  });

  let classifyResult = null;
  if (args["auto-classify"]) {
    classifyResult = await autoClassifyVault(vault, {
      skipProbe: Boolean(args["skip-probe"]),
      disableHistory: Boolean(args["no-history"]) || cfg.useBrowserHistory === false,
    });
  }

  console.log(JSON.stringify({ vaultDir: path.resolve(vaultDir), summary, classifyResult }, null, 2));
  process.exit(0);
}

if (args["auto-classify"]) {
  const classifyResult = await autoClassifyVault(vault, {
    skipProbe: Boolean(args["skip-probe"]),
    disableHistory: Boolean(args["no-history"]) || cfg.useBrowserHistory === false,
  });
  console.log(JSON.stringify({ vaultDir: path.resolve(vaultDir), classifyResult }, null, 2));
  process.exit(0);
}

console.error(`Usage:
  node src/cli-import.mjs --csv <path> [--format auto|${Object.keys(SUPPORTED_FORMATS).join("|")}] [--domains d1,d2] [--extra-deny d1,d2] [--all-strengths] [--auto-classify] [--no-history] [--skip-probe] [--keep-csv] [--allow-localhost] [--reset]
  node src/cli-import.mjs --export-tmp [--format <fmt>] [--include-abandoned]
  node src/cli-import.mjs --shred-exports
  node src/cli-import.mjs --reapply-policy [--allow-unlock]
  node src/cli-import.mjs --status`);
process.exit(1);
