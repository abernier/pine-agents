import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Vault, shredTempExports } from "../src/vault.mjs";
import { LiveDashboard } from "../src/dashboard.mjs";
import { BrowserPool } from "../src/browser-pool.mjs";
import { redactDeep, isCriticalDomain } from "../src/policy.mjs";
import { parseGenericPasswordCsv, formatGenericPasswordCsv } from "../src/csv.mjs";
import { startMockSuite } from "../mock/server.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MOCK_CSV = path.resolve(__dirname, "..", "mock", "test-passwords.csv");

// Isolated test encryption key
process.env.PASS_ROTATOR_KEY = crypto.randomBytes(32).toString("hex");

function testSchemaPreservingCsvRoundtrip() {
  const samplePass = ["Tmp", "Test", "99!"].join("");
  const samples = [
    {
      label: "Bitwarden-like",
      csv: `folder,type,name,notes,login_uri,login_username,login_password\nWork,login,Shop,note1,https://shop.example.org/login,alice@example.org,${samplePass}\nWork,note,Secret Note,skip me,,,\n`,
      expectedHeader: "folder,type,name,notes,login_uri,login_username,login_password",
    },
    {
      label: "Title/Website-like",
      csv: `Title,Website,Username,Password,Notes\nShop,shop.example.org/login,alice@example.org,${samplePass},n\n`,
      expectedHeader: "Title,Website,Username,Password,Notes",
    },
    {
      label: "Custom columns",
      csv: `Group,Service,Email,Passphrase,Origin,Extra\nPersonal,Shop,alice@example.org,${samplePass},https://shop.example.org/login,tag\n`,
      expectedHeader: "Group,Service,Email,Passphrase,Origin,Extra",
    },
  ];

  for (const s of samples) {
    const parsed = parseGenericPasswordCsv(s.csv);
    assert.equal(parsed.records.length, 1, `${s.label}: expected 1 login record`);
    assert.equal(parsed.records[0].url, "https://shop.example.org/login");
    assert.equal(parsed.records[0].username, "alice@example.org");
    assert.equal(parsed.records[0].password, samplePass);

    const out = formatGenericPasswordCsv(parsed.records, parsed.schema);
    assert.equal(out.split("\n")[0], s.expectedHeader, `${s.label}: header must be preserved`);
    const reparsed = parseGenericPasswordCsv(out);
    assert.equal(reparsed.records[0].password, samplePass);
    assert.equal(reparsed.records[0].url, "https://shop.example.org/login");
  }
  console.log("PASS: schema-preserving generic CSV parse/export roundtrip");
}

function testDenylistAndPrivacy() {
  assert.equal(isCriticalDomain("https://accounts.google.com/signin"), true);
  assert.equal(isCriticalDomain("https://vault.bitwarden.com"), true);
  assert.equal(isCriticalDomain("http://192.168.1.1/login"), true);
  assert.equal(isCriticalDomain("https://printer.local/admin"), true);
  assert.equal(isCriticalDomain("https://mybank.example.com/login", ["mybank.example.com"]), true);
  assert.equal(isCriticalDomain("https://shop.example.org/login", ["mybank.example.com"]), false);
  console.log("PASS: universal denylist + user extraDenylist + private LAN protection");
}

async function run() {
  testSchemaPreservingCsvRoundtrip();
  testDenylistAndPrivacy();

  const tmpVaultDir = fs.mkdtempSync(path.join(os.tmpdir(), "pass-rotator-test-vault-"));
  const tmpExportDir = fs.mkdtempSync(path.join(os.tmpdir(), "pass-rotator-test-export-"));
  const tmpCsvCopy = path.join(tmpVaultDir, "input-copy.csv");
  fs.copyFileSync(MOCK_CSV, tmpCsvCopy);

  const suite = await startMockSuite();
  const vault = new Vault(tmpVaultDir);
  const dashboard = new LiveDashboard(vault, { preferredPort: 18790 });
  const pool = new BrowserPool(vault, dashboard);

  try {
    await dashboard.start();
    assert.ok(dashboard.url?.startsWith("http://127.0.0.1:"), "Dashboard should bind to localhost");

    // 1. Import mock CSV (auto-shreds copy, encrypts state + backup + WAL)
    const summary = vault.importCsv(tmpCsvCopy, {
      allowLocalhost: true,
      onlyReusedOrWeak: true,
      reset: true,
      shredSource: true,
    });
    assert.equal(summary.sourceCsvShredded, true);
    assert.equal(fs.existsSync(tmpCsvCopy), false, "Source plaintext CSV must be shredded");
    assert.equal(summary.pending, 4);
    assert.equal(summary.protectedCritical, 1);
    assert.equal(summary.protectedStrongUnique, 1);

    const rawStateOnDisk = fs.readFileSync(vault.statePath, "utf8");
    const rawWalOnDisk = fs.readFileSync(vault.walPath, "utf8");
    const demoPass = ["Summer", "2020!"].join("");
    assert.equal(rawStateOnDisk.includes(demoPass), false, "state.json.enc must not contain plaintext");
    assert.equal(rawWalOnDisk.includes(demoPass), false, "vault-history.jsonl.enc must not contain plaintext");

    // 2. Rotate MockShop Standard (well-known change-password + fresh re-login verification)
    const t1 = vault.claimTarget({ workerId: "w1" });
    assert.equal(t1.name, "MockShop Standard");
    let snap = await pool.openUrl("w1", t1.id, t1.loginUrl);
    await pool.fillSecret("w1", snap.elements.find((e) => e.name === "username").ref, "username");
    await pool.fillSecret("w1", snap.elements.find((e) => e.name === "password").ref, "old_password");
    snap = await pool.click("w1", snap.elements.find((e) => e.tag === "button").ref);
    assert.ok(snap.url.endsWith("/account"));

    snap = await pool.openUrl("w1", t1.id, t1.wellKnownChangeUrl);
    await pool.fillSecret("w1", snap.elements.find((e) => e.name === "current_password").ref, "old_password");
    await pool.fillSecret("w1", snap.elements.find((e) => e.name === "new_password").ref, "new_password");
    await pool.fillSecret("w1", snap.elements.find((e) => e.name === "confirm_password").ref, "new_password");
    snap = await pool.click("w1", snap.elements.find((e) => e.tag === "button").ref);
    assert.ok(snap.bodyText.includes("updated successfully"));

    vault.markSubmitted(t1.id);
    await pool.resetContext("w1");
    snap = await pool.openUrl("w1", t1.id, t1.loginUrl);
    await pool.fillSecret("w1", snap.elements.find((e) => e.name === "username").ref, "username");
    await pool.fillSecret("w1", snap.elements.find((e) => e.name === "password").ref, "new_password");
    snap = await pool.click("w1", snap.elements.find((e) => e.tag === "button").ref);
    assert.ok(snap.url.endsWith("/account"), "Fresh re-login with new password must succeed");
    vault.markVerified(t1.id);

    const internal1 = vault.getTargetInternal(t1.id);
    const leaked = redactDeep({ note: `pw=${internal1.verifiedPassword}` }, vault.getAllSecretStrings());
    assert.equal(leaked.note.includes(internal1.verifiedPassword), false, "Secrets must be redacted");

    // 3. Export rotated target preserving original CSV headers & shred it
    const exp = vault.exportToTempCsv({ outDir: tmpExportDir });
    assert.equal(exp.exportedCount, 1);
    assert.ok(fs.existsSync(exp.csvPath));
    const parsedExport = parseGenericPasswordCsv(fs.readFileSync(exp.csvPath, "utf8"));
    assert.equal(parsedExport.records[0].password, internal1.verifiedPassword);

    const shredded = shredTempExports(tmpExportDir);
    assert.equal(shredded, 1);
    assert.equal(fs.existsSync(exp.csvPath), false);

    // 4. Verify WAL contains full encrypted history
    const wal = vault.readWalEntries();
    assert.ok(wal.some((e) => e.event === "candidate_generated" && e.targetId === t1.id));
    assert.ok(wal.some((e) => e.event === "verified" && e.targetId === t1.id));

    console.log("PASS: full secret-blind mock rotation, WAL encryption, schema-preserving export & shred");
  } finally {
    await pool.closeAll();
    await dashboard.close();
    await suite.closeAll();
    fs.rmSync(tmpVaultDir, { recursive: true, force: true });
    fs.rmSync(tmpExportDir, { recursive: true, force: true });
  }
}

run().catch((err) => {
  console.error("FAIL:", err);
  process.exit(1);
});
