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
import { parsePasswordManagerCsv, formatPasswordManagerCsv } from "../src/formats.mjs";
import { startMockSuite } from "../mock/server.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MOCK_CSV = path.resolve(__dirname, "..", "mock", "test-passwords.csv");

// Isolated test encryption key (never touches OS Keychain / Touch ID)
process.env.PASS_ROTATOR_TEST_KEY = crypto.randomBytes(32).toString("hex");

function testMultiPasswordManagerFormats() {
  const sampleRecords = [
    {
      name: "Example Shop",
      url: "https://shop.example.org/login",
      username: "user@example.org",
      password: ["Tmp", "Test", "99!"].join(""),
      note: "rotated",
    },
  ];
  const formats = ["chrome", "1password", "bitwarden", "apple", "firefox", "keepassxc", "proton", "dashlane", "generic"];
  for (const fmt of formats) {
    const csv = formatPasswordManagerCsv(sampleRecords, fmt);
    const parsed = parsePasswordManagerCsv(csv, "auto");
    assert.equal(parsed.records.length, 1, `Expected 1 record for format ${fmt}`);
    assert.equal(parsed.records[0].url, sampleRecords[0].url, `URL mismatch for ${fmt}`);
    assert.equal(parsed.records[0].username, sampleRecords[0].username, `Username mismatch for ${fmt}`);
    assert.equal(parsed.records[0].password, sampleRecords[0].password, `Password mismatch for ${fmt}`);
  }
  console.log("PASS: multi-password-manager CSV parse/export roundtrip (9 formats)");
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
  testMultiPasswordManagerFormats();
  testDenylistAndPrivacy();

  const tmpVaultDir = fs.mkdtempSync(path.join(os.tmpdir(), "pass-rotator-test-vault-"));
  const tmpExportDir = fs.mkdtempSync(path.join(os.tmpdir(), "pass-rotator-test-export-"));
  const tmpCsvCopy = path.join(tmpVaultDir, "input-copy.csv");
  fs.copyFileSync(MOCK_CSV, tmpCsvCopy);

  const suite = await startMockSuite();
  const vault = new Vault(tmpVaultDir, { requireTouchId: false });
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
    assert.equal(summary.detectedFormat, "chrome");
    assert.equal(summary.sourceCsvShredded, true);
    assert.equal(fs.existsSync(tmpCsvCopy), false, "Source plaintext CSV must be shredded");
    assert.equal(summary.pending, 4);
    assert.equal(summary.protectedCritical, 1);
    assert.equal(summary.protectedStrongUnique, 1);

    // Ensure zero plaintext secrets on disk inside vaultDir
    const rawStateOnDisk = fs.readFileSync(vault.statePath, "utf8");
    const rawWalOnDisk = fs.readFileSync(vault.walPath, "utf8");
    const demoPass = ["Summer", "2020!"].join("");
    assert.equal(rawStateOnDisk.includes(demoPass), false, "state.json.enc must not contain plaintext");
    assert.equal(rawWalOnDisk.includes(demoPass), false, "vault-history.jsonl.enc must not contain plaintext");

    // 2. Rotate MockShop Standard (well-known change-password + fresh re-login verification)
    const t1 = vault.claimTarget({ workerId: "w1" });
    assert.equal(t1.name, "MockShop Standard");
    let snap = await pool.openUrl("w1", t1.id, t1.loginUrl);
    const uRef1 = snap.elements.find((e) => e.name === "username").ref;
    const pRef1 = snap.elements.find((e) => e.name === "password").ref;
    const btn1 = snap.elements.find((e) => e.tag === "button").ref;
    await pool.fillSecret("w1", uRef1, "username");
    await pool.fillSecret("w1", pRef1, "old_password");
    snap = await pool.click("w1", btn1);
    assert.ok(snap.url.endsWith("/account"));

    snap = await pool.openUrl("w1", t1.id, t1.wellKnownChangeUrl);
    const curRef = snap.elements.find((e) => e.name === "current_password").ref;
    const newRef = snap.elements.find((e) => e.name === "new_password").ref;
    const confRef = snap.elements.find((e) => e.name === "confirm_password").ref;
    const subRef = snap.elements.find((e) => e.tag === "button").ref;
    await pool.fillSecret("w1", curRef, "old_password");
    await pool.fillSecret("w1", newRef, "new_password");
    await pool.fillSecret("w1", confRef, "new_password");
    snap = await pool.click("w1", subRef);
    assert.ok(snap.bodyText.includes("updated successfully"));

    vault.markSubmitted(t1.id);
    await pool.resetContext("w1");
    snap = await pool.openUrl("w1", t1.id, t1.loginUrl);
    await pool.fillSecret("w1", snap.elements.find((e) => e.name === "username").ref, "username");
    await pool.fillSecret("w1", snap.elements.find((e) => e.name === "password").ref, "new_password");
    snap = await pool.click("w1", snap.elements.find((e) => e.tag === "button").ref);
    assert.ok(snap.url.endsWith("/account"), "Fresh re-login with new password must succeed");
    vault.markVerified(t1.id);

    // Verify redaction blocks every secret from leaking in output
    const internal1 = vault.getTargetInternal(t1.id);
    const leaked = redactDeep({ note: `pw=${internal1.verifiedPassword}` }, vault.getAllSecretStrings());
    assert.equal(leaked.note.includes(internal1.verifiedPassword), false, "Secrets must be redacted");

    // 3. Export rotated target to temp CSV in Bitwarden format and shred it
    const exp = vault.exportToTempCsv({ outDir: tmpExportDir, format: "bitwarden" });
    assert.equal(exp.exportedCount, 1);
    assert.equal(exp.format, "bitwarden");
    assert.ok(fs.existsSync(exp.csvPath));
    const parsedExport = parsePasswordManagerCsv(fs.readFileSync(exp.csvPath, "utf8"), "auto");
    assert.equal(parsedExport.format, "bitwarden");
    assert.equal(parsedExport.records[0].password, internal1.verifiedPassword);

    const shredded = shredTempExports(tmpExportDir);
    assert.equal(shredded, 1);
    assert.equal(fs.existsSync(exp.csvPath), false);

    // 4. Verify WAL contains full encrypted history
    const wal = vault.readWalEntries();
    assert.ok(wal.some((e) => e.event === "candidate_generated" && e.targetId === t1.id));
    assert.ok(wal.some((e) => e.event === "verified" && e.targetId === t1.id));

    console.log("PASS: full secret-blind mock rotation, WAL encryption, Bitwarden export & shred");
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
