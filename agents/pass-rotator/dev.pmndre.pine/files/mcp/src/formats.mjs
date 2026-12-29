/**
 * Multi-password-manager CSV parser & exporter (RFC 4180).
 * Supports Chrome / Google Password Manager / Brave / Edge / Arc,
 * 1Password, Bitwarden / Vaultwarden, Apple Passwords (iCloud Keychain),
 * Firefox, KeePassXC, Proton Pass, Dashlane, and Generic CSV.
 */

export const SUPPORTED_FORMATS = {
  chrome: {
    id: "chrome",
    label: "Chrome / Google Password Manager / Brave / Edge / Arc",
    importHint: "Open chrome://password-manager/settings (or browser Passwords settings) -> Import passwords -> select the temporary CSV.",
  },
  "1password": {
    id: "1password",
    label: "1Password",
    importHint: "Open 1Password.com or the 1Password app -> Import -> Other / CSV -> map Title, Url, Username, Password, Notes.",
  },
  bitwarden: {
    id: "bitwarden",
    label: "Bitwarden / Vaultwarden",
    importHint: "Open Bitwarden Web Vault or Desktop -> Tools -> Import data -> Format: Bitwarden (csv) -> select the temporary CSV.",
  },
  apple: {
    id: "apple",
    label: "Apple Passwords / iCloud Keychain / Safari",
    importHint: "Open Apple Passwords app (or Safari -> File -> Import From -> Passwords CSV File) -> select the temporary CSV.",
  },
  firefox: {
    id: "firefox",
    label: "Firefox Passwords",
    importHint: "Open about:logins -> menu (...) -> Import from a File -> select the temporary CSV.",
  },
  keepassxc: {
    id: "keepassxc",
    label: "KeePassXC",
    importHint: "Open KeePassXC -> Database -> Import -> CSV File -> map Group, Title, Username, Password, URL, Notes.",
  },
  proton: {
    id: "proton",
    label: "Proton Pass",
    importHint: "Open Proton Pass -> Settings -> Import -> Generic CSV / Proton Pass CSV -> select the temporary CSV.",
  },
  dashlane: {
    id: "dashlane",
    label: "Dashlane",
    importHint: "Open Dashlane -> Settings -> Import data -> CSV -> select the temporary CSV.",
  },
  generic: {
    id: "generic",
    label: "Generic CSV (name,url,username,password,note)",
    importHint: "Import the temporary CSV into your password manager using standard columns: name, url, username, password, note.",
  },
};

/**
 * RFC 4180 CSV parser (handles quoted fields, escaped double-quotes, embedded newlines).
 */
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

export function parseCsv(text) {
  const rows = parseCsvMatrix(text);
  if (!rows.length) return [];
  const headers = rows[0].map((h) => h.trim().toLowerCase());
  return rows
    .slice(1)
    .filter((r) => r.some((cell) => cell.trim() !== ""))
    .map((r) => {
      const obj = {};
      for (let i = 0; i < headers.length; i++) {
        obj[headers[i]] = r[i] ?? "";
      }
      return obj;
    });
}

export function csvEscape(value) {
  const s = String(value ?? "");
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

/**
 * Auto-detect password manager format from CSV header names.
 */
export function detectCsvFormat(rawHeaders) {
  const raw = rawHeaders.map((h) => h.trim());
  const lower = new Set(raw.map((h) => h.toLowerCase()));

  if (lower.has("login_uri") && lower.has("login_password")) {
    return "bitwarden";
  }
  if (lower.has("httprealm") || lower.has("formactionorigin") || lower.has("timepasswordchanged")) {
    return "firefox";
  }
  if (lower.has("group") && lower.has("title") && lower.has("url") && lower.has("password")) {
    return "keepassxc";
  }
  if (lower.has("username2") && lower.has("otpsecret")) {
    return "dashlane";
  }
  if (lower.has("email") && lower.has("totp") && lower.has("url") && lower.has("password")) {
    return "proton";
  }
  if (raw.includes("Title") && raw.includes("URL") && raw.includes("OTPAuth")) {
    return "apple";
  }
  if (
    (raw.includes("Title") && (raw.includes("Url") || raw.includes("Website")) && raw.includes("Password")) ||
    (lower.has("title") && lower.has("website") && lower.has("password"))
  ) {
    return "1password";
  }
  if (lower.has("title") && lower.has("url") && lower.has("notes") && !lower.has("name")) {
    return "apple";
  }
  if (lower.has("name") && lower.has("url") && lower.has("username") && lower.has("password")) {
    return "chrome";
  }
  return "generic";
}

function firstNonEmpty(obj, keys) {
  for (const k of keys) {
    const v = obj[k];
    if (typeof v === "string" && v.trim() !== "") return v.trim();
  }
  return "";
}

function firstRaw(obj, keys) {
  for (const k of keys) {
    const v = obj[k];
    if (typeof v === "string" && v !== "") return v;
  }
  return "";
}

function normalizeUrl(rawUrl) {
  const s = String(rawUrl || "").trim();
  if (!s) return "";
  // Bitwarden can store multiple URIs separated by newlines/commas; take first http(s) URI
  const firstLine = s.split(/[\r\n]+/).map((x) => x.trim()).find(Boolean) || "";
  if (!firstLine) return "";
  if (/^https?:\/\//i.test(firstLine)) return firstLine;
  if (/^[a-z0-9.-]+\.[a-z]{2,}(\/.*)?$/i.test(firstLine)) {
    return `https://${firstLine}`;
  }
  return firstLine;
}

/**
 * Parse any supported password-manager CSV export into normalized records:
 * { format, records: [{ name, url, username, password, note }] }
 */
export function parsePasswordManagerCsv(text, forcedFormat = "auto") {
  const matrix = parseCsvMatrix(text);
  if (!matrix.length) {
    return { format: forcedFormat === "auto" ? "generic" : forcedFormat, records: [] };
  }
  const rawHeaders = matrix[0].map((h) => h.trim());
  const lowerHeaders = rawHeaders.map((h) => h.toLowerCase());
  const detected = forcedFormat && forcedFormat !== "auto" ? forcedFormat : detectCsvFormat(rawHeaders);

  const records = [];
  for (const row of matrix.slice(1)) {
    if (!row.some((cell) => cell.trim() !== "")) continue;
    const obj = {};
    for (let i = 0; i < lowerHeaders.length; i++) {
      obj[lowerHeaders[i]] = row[i] ?? "";
    }

    // Bitwarden CSV includes secure notes/cards/identities; keep login items only
    if (detected === "bitwarden" && obj.type && obj.type.trim().toLowerCase() !== "login") {
      continue;
    }

    const rawUrl = firstNonEmpty(obj, [
      "login_uri",
      "url",
      "uri",
      "website",
      "origin",
      "web address",
      "site",
      "hostname",
    ]);
    const url = normalizeUrl(rawUrl);

    const username = firstNonEmpty(obj, [
      "login_username",
      "username",
      "email",
      "login",
      "user",
      "account",
      "username2",
    ]);

    const password = firstRaw(obj, [
      "login_password",
      "password",
      "pass",
      "passphrase",
    ]);

    const name = firstNonEmpty(obj, [
      "name",
      "title",
      "site",
      "service",
    ]);

    const note = firstNonEmpty(obj, [
      "note",
      "notes",
      "comments",
      "extra",
    ]);

    records.push({ name, url, username, password, note });
  }

  return { format: detected, records };
}

/**
 * Format normalized records into the target password manager's native CSV schema.
 */
export function formatPasswordManagerCsv(records, format = "chrome") {
  const fmt = SUPPORTED_FORMATS[format] ? format : "chrome";

  if (fmt === "bitwarden") {
    const lines = [
      "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp",
    ];
    for (const r of records) {
      lines.push(
        [
          "",
          "",
          "login",
          r.name,
          r.note ?? "",
          "",
          "0",
          r.url,
          r.username,
          r.password,
          "",
        ]
          .map(csvEscape)
          .join(",")
      );
    }
    return `${lines.join("\n")}\n`;
  }

  if (fmt === "1password") {
    const lines = ["Title,Url,Username,Password,OTPAuth,Notes"];
    for (const r of records) {
      lines.push([r.name, r.url, r.username, r.password, "", r.note ?? ""].map(csvEscape).join(","));
    }
    return `${lines.join("\n")}\n`;
  }

  if (fmt === "apple") {
    const lines = ["Title,URL,Username,Password,Notes,OTPAuth"];
    for (const r of records) {
      lines.push([r.name, r.url, r.username, r.password, r.note ?? "", ""].map(csvEscape).join(","));
    }
    return `${lines.join("\n")}\n`;
  }

  if (fmt === "firefox") {
    const now = String(Date.now());
    const lines = [
      "url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged",
    ];
    for (const r of records) {
      lines.push([r.url, r.username, r.password, "", "", "", now, now, now].map(csvEscape).join(","));
    }
    return `${lines.join("\n")}\n`;
  }

  if (fmt === "keepassxc") {
    const lines = ["Group,Title,Username,Password,URL,Notes,TOTP"];
    for (const r of records) {
      lines.push(["Root", r.name, r.username, r.password, r.url, r.note ?? "", ""].map(csvEscape).join(","));
    }
    return `${lines.join("\n")}\n`;
  }

  if (fmt === "proton") {
    const lines = ["name,url,email,username,password,note,totp"];
    for (const r of records) {
      const isEmail = r.username.includes("@");
      lines.push(
        [
          r.name,
          r.url,
          isEmail ? r.username : "",
          isEmail ? "" : r.username,
          r.password,
          r.note ?? "",
          "",
        ]
          .map(csvEscape)
          .join(",")
      );
    }
    return `${lines.join("\n")}\n`;
  }

  if (fmt === "dashlane") {
    const lines = ["username,username2,username3,title,password,note,url,category,otpSecret"];
    for (const r of records) {
      lines.push([r.username, "", "", r.name, r.password, r.note ?? "", r.url, "", ""].map(csvEscape).join(","));
    }
    return `${lines.join("\n")}\n`;
  }

  // chrome & generic
  const lines = ["name,url,username,password,note"];
  for (const r of records) {
    lines.push([r.name, r.url, r.username, r.password, r.note ?? ""].map(csvEscape).join(","));
  }
  return `${lines.join("\n")}\n`;
}
