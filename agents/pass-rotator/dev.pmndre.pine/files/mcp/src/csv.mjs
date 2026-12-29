/**
 * Schema-agnostic, schema-preserving RFC 4180 CSV parser & exporter.
 * Works with any password-manager CSV export without hardcoding vendor formats:
 * - Maps url / username / password / name / note columns generically (or via explicit overrides).
 * - Preserves the original CSV column headers & per-row non-secret metadata so exports
 *   match the owner's source schema natively (with standard 5-column CSV as fallback).
 */

export const STANDARD_SCHEMA = {
  headers: ["name", "url", "username", "password", "note"],
  cols: { name: 0, url: 1, username: 2, password: 3, note: 4 },
};

export function parseCsvMatrix(text) {
  const rows = [];
  let row = [];
  let field = "";
  let inQuotes = false;
  const str = String(text ?? "").replace(/^\uFEFF/, "");

  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (inQuotes) {
      if (ch === '"') {
        if (str[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      row.push(field);
      field = "";
    } else if (ch === "\r" && str[i + 1] === "\n") {
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
      i++;
    } else if (ch === "\n") {
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

export function csvEscape(value) {
  const s = String(value ?? "");
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function colIdx(lowerHeaders, overrideName, candidates) {
  if (overrideName) {
    const idx = lowerHeaders.indexOf(overrideName.trim().toLowerCase());
    if (idx >= 0) return idx;
  }
  for (const c of candidates) {
    const idx = lowerHeaders.indexOf(c);
    if (idx >= 0) return idx;
  }
  for (const c of candidates) {
    const idx = lowerHeaders.findIndex((h) => h.includes(c));
    if (idx >= 0) return idx;
  }
  return -1;
}

function normalizeUrl(raw) {
  const first = String(raw || "")
    .split(/[\r\n]+/)
    .map((s) => s.trim())
    .find(Boolean) || "";
  if (!first) return "";
  if (/^https?:\/\//i.test(first)) return first;
  if (/^[a-z0-9.-]+\.[a-z]{2,}(\/.*)?$/i.test(first)) return `https://${first}`;
  return first;
}

/**
 * Parses any password-manager CSV and returns normalized records plus the original schema
 * so exports can round-trip back to the exact same CSV structure.
 */
export function parseGenericPasswordCsv(text, overrides = {}) {
  const matrix = parseCsvMatrix(text);
  if (!matrix.length) {
    return { schema: STANDARD_SCHEMA, records: [] };
  }

  const headers = matrix[0].map((h) => h.trim());
  const lower = headers.map((h) => h.toLowerCase());

  const cols = {
    url: colIdx(lower, overrides.url, ["login_uri", "url", "uri", "website", "origin", "web address", "hostname"]),
    username: colIdx(lower, overrides.username, ["login_username", "username", "email", "login", "user", "account"]),
    password: colIdx(lower, overrides.password, ["login_password", "password", "passphrase", "pass"]),
    name: colIdx(lower, overrides.name, ["name", "title", "service", "site"]),
    note: colIdx(lower, overrides.note, ["note", "notes", "comments", "extra"]),
    type: colIdx(lower, null, ["type"]),
  };

  const schema = { headers, cols };
  const records = [];

  for (const row of matrix.slice(1)) {
    if (!row.some((cell) => cell.trim() !== "")) continue;

    // Skip non-login items (e.g. secure notes / cards) when a `type` column is present
    if (cols.type >= 0) {
      const itemType = String(row[cols.type] || "").trim().toLowerCase();
      if (itemType && itemType !== "login" && itemType !== "password") continue;
    }

    const pwIdx = cols.password;
    const url = cols.url >= 0 ? normalizeUrl(row[cols.url]) : "";
    const username = cols.username >= 0 ? String(row[cols.username] || "").trim() : "";
    const secret = pwIdx >= 0 ? String(row[pwIdx] ?? "") : "";
    const name = cols.name >= 0 ? String(row[cols.name] || "").trim() : "";
    const note = cols.note >= 0 ? String(row[cols.note] || "").trim() : "";

    // Keep non-secret template cells (masking password & username) for faithful schema round-trip
    const rowTemplate = headers.map((_, i) =>
      i === pwIdx || i === cols.username ? "" : String(row[i] ?? "")
    );

    records.push({ name, url, username, password: secret, note, rowTemplate });
  }

  return { schema, records };
}

/**
 * Formats records either into the original source CSV schema (default) or the standard 5-column CSV.
 */
export function formatGenericPasswordCsv(records, schema = null) {
  const useSchema =
    schema && Array.isArray(schema.headers) && schema.headers.length > 0 && schema.cols && schema.cols.password >= 0
      ? schema
      : STANDARD_SCHEMA;

  const lines = [useSchema.headers.map(csvEscape).join(",")];
  const { cols } = useSchema;

  for (const r of records) {
    const cells =
      Array.isArray(r.rowTemplate) && r.rowTemplate.length === useSchema.headers.length
        ? [...r.rowTemplate]
        : new Array(useSchema.headers.length).fill("");

    if (cols.name >= 0) cells[cols.name] = r.name ?? cells[cols.name] ?? "";
    if (cols.url >= 0) cells[cols.url] = r.url ?? cells[cols.url] ?? "";
    if (cols.username >= 0) cells[cols.username] = r.username ?? "";
    if (cols.password >= 0) cells[cols.password] = r.password ?? "";
    if (cols.note >= 0) cells[cols.note] = r.note ?? cells[cols.note] ?? "";

    lines.push(cells.map(csvEscape).join(","));
  }

  return `${lines.join("\n")}\n`;
}
