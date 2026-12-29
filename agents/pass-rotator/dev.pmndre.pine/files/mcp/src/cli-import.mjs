#!/usr/bin/env node
/**
 * Owner-only local CLI for the AES-256-GCM encrypted pass-rotator vault.
 *
 * Examples:
 *   node src/cli-import.mjs --csv /path/to/passwords.csv --auto-classify --reset
 *   node src/cli-import.mjs --csv /path/to/passwords.csv --domains "site1.com,site2.com" --keep-csv --reset
 *   node src/cli-import.mjs --export-tmp [--standard-csv]
 *   node src/cli-import.mjs --shred-exports
 *   node src/cli-import.mjs --reapply-policy [--allow-unlock]
 *   node src/cli-import.mjs --status
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DEFAULT_VAULT_DIR, loadConfig } from "./config.mjs";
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
    includeInactive: args["active-only"] ? false : true,
    outDir: args["out-dir"] || os.tmpdir(),
    standardCsv: Boolean(args["standard-csv"]),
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

function readDomainList(filePath) {
  if (!filePath) return null;
  return fs
    .readFileSync(filePath, "utf8")
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter((s) => s && !s.startsWith("#"));
}

if (args.csv) {
  const allowlistDomains = args.domains
    ? String(args.domains).split(",").map((s) => s.trim()).filter(Boolean)
    : readDomainList(args["domains-file"]);

  const extraDenylist = args["extra-deny"]
    ? String(args["extra-deny"]).split(",").map((s) => s.trim()).filter(Boolean)
    : [];

  const columnOverrides = {
    url: args["col-url"],
    username: args["col-user"],
    password: args["col-pass"],
    name: args["col-name"],
    note: args["col-note"],
  };

  const summary = vault.importCsv(args.csv, {
    columnOverrides,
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
      activeDomains: readDomainList(args["active-domains"]),
    });
  }

  console.log(JSON.stringify({ vaultDir: path.resolve(vaultDir), summary, classifyResult }, null, 2));
  process.exit(0);
}

if (args["auto-classify"]) {
  const classifyResult = await autoClassifyVault(vault, {
    skipProbe: Boolean(args["skip-probe"]),
    activeDomains: readDomainList(args["active-domains"]),
  });
  console.log(JSON.stringify({ vaultDir: path.resolve(vaultDir), classifyResult }, null, 2));
  process.exit(0);
}

console.error(`Usage:
  node src/cli-import.mjs --csv <path> [--domains d1,d2] [--extra-deny d1,d2] [--col-url H --col-user H --col-pass H] [--all-strengths] [--auto-classify] [--active-domains file] [--skip-probe] [--keep-csv] [--allow-localhost] [--reset]
  node src/cli-import.mjs --export-tmp [--standard-csv] [--active-only]
  node src/cli-import.mjs --shred-exports
  node src/cli-import.mjs --reapply-policy [--allow-unlock]
  node src/cli-import.mjs --status`);
process.exit(1);
