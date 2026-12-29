import { chromium } from "playwright-core";
import { isAllowedNavigationUrl, redactDeep, redactSecrets } from "./policy.mjs";
import { loadConfig } from "./config.mjs";

/**
 * Launches Chromium via Playwright's native cross-platform resolution:
 * 1. Explicit PLAYWRIGHT_EXECUTABLE_PATH if provided
 * 2. Installed system Chrome (`channel: "chrome"`)
 * 3. Playwright's own bundled Chromium (`npx playwright-core install chromium`)
 */
export async function launchChromium({ headed = process.env.PASS_ROTATOR_HEADED === "1" } = {}) {
  const baseOpts = {
    headless: !headed,
    ignoreDefaultArgs: ["--enable-automation"],
    args: [
      ...(headed ? [] : ["--headless=new"]),
      "--disable-blink-features=AutomationControlled",
      "--no-first-run",
      "--no-default-browser-check",
      "--window-size=1440,900",
    ],
  };

  if (process.env.PLAYWRIGHT_EXECUTABLE_PATH) {
    return chromium.launch({ ...baseOpts, executablePath: process.env.PLAYWRIGHT_EXECUTABLE_PATH });
  }

  try {
    return await chromium.launch({ ...baseOpts, channel: "chrome" });
  } catch {
    return chromium.launch(baseOpts);
  }
}

export class BrowserPool {
  constructor(vault, dashboard) {
    this.vault = vault;
    this.dashboard = dashboard;
    this.browser = null;
    this.workers = new Map();
  }

  async #ensureBrowser() {
    if (this.browser && this.browser.isConnected()) return this.browser;
    this.browser = await launchChromium();
    return this.browser;
  }

  async ensureWorker(workerId, targetId) {
    const existing = this.workers.get(workerId);
    if (existing && !existing.page.isClosed()) {
      if (targetId && existing.targetId !== targetId) {
        existing.targetId = targetId;
      }
      return existing;
    }
    const cfg = loadConfig(this.vault.vaultDir);
    const browser = await this.#ensureBrowser();
    const contextOpts = { viewport: { width: 1440, height: 900 } };
    if (cfg.locale) contextOpts.locale = cfg.locale;
    if (cfg.timezone) contextOpts.timezoneId = cfg.timezone;

    const context = await browser.newContext(contextOpts);
    await context.addInitScript(() => {
      Object.defineProperty(navigator, "webdriver", { get: () => undefined });
      if (!window.chrome) window.chrome = { runtime: {} };
    });

    const page = await context.newPage();
    page.setDefaultTimeout(15000);
    const worker = {
      context,
      page,
      targetId: targetId || null,
      lastHttpStatus: null,
      allowedExtraDomains: new Set(),
    };
    this.workers.set(workerId, worker);
    return worker;
  }

  async resetContext(workerId) {
    const existing = this.workers.get(workerId);
    const targetId = existing?.targetId || null;
    if (existing) {
      try {
        await existing.context.close();
      } catch {}
      this.workers.delete(workerId);
    }
    const fresh = await this.ensureWorker(workerId, targetId);
    this.dashboard.recordEvent(workerId, "Reset browser context (clean cookies for verification)");
    return fresh;
  }

  async closeWorker(workerId) {
    const existing = this.workers.get(workerId);
    if (existing) {
      try {
        await existing.context.close();
      } catch {}
      this.workers.delete(workerId);
    }
    this.dashboard.removeWorker(workerId);
  }

  async closeAll() {
    for (const workerId of Array.from(this.workers.keys())) {
      await this.closeWorker(workerId);
    }
    if (this.browser) {
      try {
        await this.browser.close();
      } catch {}
      this.browser = null;
    }
  }

  async #enforceMasking(page) {
    try {
      await page.evaluate(() => {
        const inputs = document.querySelectorAll('input[data-pr-secret="1"], input[type="password"], input[autocomplete*="password"]');
        for (const el of inputs) {
          if (el.getAttribute("data-pr-secret") === "1" && el.type !== "password") {
            el.type = "password";
          }
        }
      });
    } catch {}
  }

  async #captureDashboardFrame(workerId, worker, actionLabel) {
    try {
      await this.#enforceMasking(worker.page);
      const buf = await worker.page.screenshot({ type: "jpeg", quality: 65 });
      const target = worker.targetId ? this.vault.state.targets[worker.targetId] : null;
      const secrets = this.vault.getAllSecretStrings();
      this.dashboard.updateWorker(workerId, {
        targetId: worker.targetId,
        domain: target?.domain || "",
        url: redactSecrets(worker.page.url(), secrets),
        lastAction: redactSecrets(actionLabel, secrets),
        frameBase64: buf.toString("base64"),
      });
    } catch {}
  }

  #isDomainAllowedForWorker(worker, target, candidateUrl) {
    const check = isAllowedNavigationUrl(target.url, candidateUrl, {
      allowLocalhost: Boolean(this.vault.state.allowLocalhost),
      extraDenylist: this.vault.state.extraDenylist || [],
    });
    if (check.allowed) return check;
    if (check.reason?.startsWith("Cross-domain navigation blocked") && worker?.allowedExtraDomains?.size) {
      try {
        const host = new URL(candidateUrl).hostname.toLowerCase();
        for (const extra of worker.allowedExtraDomains) {
          if (host === extra || host.endsWith(`.${extra}`)) return { allowed: true };
        }
      } catch {}
    }
    return check;
  }

  async openUrl(workerId, targetId, url, { allowCrossDomainOnce = false } = {}) {
    const target = this.vault.getTargetInternal(targetId);
    const worker = await this.ensureWorker(workerId, targetId);
    const check = this.#isDomainAllowedForWorker(worker, target, url);
    if (!check.allowed) {
      if (allowCrossDomainOnce && check.reason?.startsWith("Cross-domain navigation blocked")) {
        try {
          const uHost = new URL(url).hostname.toLowerCase();
          const parts = uHost.split(".").filter(Boolean);
          const reg = parts.length > 2 ? parts.slice(-2).join(".") : uHost;
          worker.allowedExtraDomains.add(reg);
        } catch {}
      } else {
        throw new Error(`Navigation blocked by policy: ${check.reason}`);
      }
    }

    let httpStatus = null;
    let navError = null;
    try {
      const resp = await worker.page.goto(url, { waitUntil: "domcontentloaded", timeout: 15000 });
      httpStatus = resp ? resp.status() : null;
      await worker.page.waitForTimeout(350);
    } catch (err) {
      navError = err.message || String(err);
    }

    worker.lastHttpStatus = httpStatus;

    const landedUrl = worker.page.url();
    if (landedUrl && landedUrl !== "about:blank") {
      const landedCheck = this.#isDomainAllowedForWorker(worker, target, landedUrl);
      if (!landedCheck.allowed) {
        if (landedCheck.reason?.startsWith("Cross-domain navigation blocked")) {
          try {
            const landedHost = new URL(landedUrl).hostname.toLowerCase();
            const parts = landedHost.split(".").filter(Boolean);
            const reg = parts.length > 2 ? parts.slice(-2).join(".") : landedHost;
            worker.allowedExtraDomains.add(reg);
          } catch {}
        } else {
          await worker.page.goto("about:blank");
          throw new Error(`Redirect blocked by policy: ${landedCheck.reason}`);
        }
      }
    }

    this.dashboard.recordEvent(workerId, `open_url ${url} -> HTTP ${httpStatus ?? "ERR"}`);
    await this.#captureDashboardFrame(workerId, worker, `open_url (${httpStatus ?? "ERR"})`);

    if (navError) {
      const secrets = this.vault.getAllSecretStrings();
      return { ok: false, httpStatus, error: redactSecrets(navError, secrets) };
    }
    return this.snapshot(workerId);
  }

  async snapshot(workerId, { query = "" } = {}) {
    const worker = this.workers.get(workerId);
    if (!worker || worker.page.isClosed()) {
      throw new Error(`No open page for worker "${workerId}". Call open_url first.`);
    }
    const page = worker.page;
    await this.#enforceMasking(page);

    const raw = await page.evaluate((q) => {
      const isVisible = (el) => {
        const style = window.getComputedStyle(el);
        if (!style || style.display === "none" || style.visibility === "hidden" || parseFloat(style.opacity) === 0) {
          return false;
        }
        const rect = el.getBoundingClientRect();
        return rect.width > 0 && rect.height > 0;
      };

      document.querySelectorAll("[data-pr-ref]").forEach((el) => el.removeAttribute("data-pr-ref"));

      const selector = 'input, button, select, textarea, [role="button"], [role="textbox"], [role="tab"], [role="menuitem"], summary, a, [role="link"]';
      let rawNodes = Array.from(document.querySelectorAll(selector)).filter(isVisible);

      const qLow = (q || "").trim().toLowerCase();
      const nodeText = (el) =>
        `${el.innerText || ""} ${el.getAttribute("href") || ""} ${el.getAttribute("aria-label") || ""} ${el.getAttribute("placeholder") || ""} ${el.getAttribute("name") || ""} ${el.id || ""}`.toLowerCase();

      if (qLow) {
        const matching = rawNodes.filter((el) => nodeText(el).includes(qLow));
        if (matching.length > 0) rawNodes = matching;
      }

      const scoreNode = (el) => {
        const tag = el.tagName.toLowerCase();
        const role = el.getAttribute("role") || "";
        const txt = nodeText(el);
        if (tag === "input" || tag === "textarea" || tag === "select") return 0;
        if (/password|passwort|contrase|mot de passe|mdp|securit|sicher|segurid|identit|reset|oubli|forgot|change|modify|modifier|code|verif|confirm|send|submit|save|update/.test(txt)) {
          return 1;
        }
        if (tag === "button" || role === "button" || role === "tab" || role === "menuitem") return 2;
        if (/login|log\s*in|sign\s*in|connexion|connect|account|compte|konto|cuenta|profile|profil|settings|param|accept|agree|continue|reject|close/.test(txt)) {
          return 3;
        }
        return 4;
      };
      rawNodes.sort((a, b) => scoreNode(a) - scoreNode(b));

      const elements = [];
      let idx = 0;

      for (const el of rawNodes) {
        if (idx >= 65) break;
        const tag = el.tagName.toLowerCase();
        const type = tag === "input" ? (el.getAttribute("type") || "text").toLowerCase() : "";
        if (type === "hidden") continue;

        const ref = `e${++idx}`;
        el.setAttribute("data-pr-ref", ref);

        let label = "";
        if (el.id) {
          const lbl = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
          if (lbl) label = (lbl.innerText || "").trim();
        }
        if (!label) {
          const parentLbl = el.closest("label");
          if (parentLbl) label = (parentLbl.innerText || "").trim();
        }
        if (!label) {
          label = (el.getAttribute("aria-label") || el.getAttribute("placeholder") || el.getAttribute("title") || "").trim();
        }

        const isSecretField = type === "password" || el.getAttribute("data-pr-secret") === "1";
        const text = (el.innerText || el.getAttribute("value") || "").trim().slice(0, 60);

        const item = { ref, tag };
        if (type) item.type = type;
        const nm = el.getAttribute("name");
        if (nm) item.name = nm.slice(0, 40);
        if (label) item.label = label.slice(0, 60);
        if (tag === "input" || tag === "textarea") {
          if (isSecretField) item.text = "[MASKED]";
          if (el.value && el.value.length > 0) item.filled = true;
        } else if (text) {
          item.text = text;
        }
        if (tag === "a") {
          const href = el.getAttribute("href");
          if (href && !href.startsWith("javascript:")) item.href = href.slice(0, 120);
        }
        elements.push(item);
      }

      const bodyText = (document.body?.innerText || "").replace(/\s+/g, " ").trim().slice(0, 900);

      return {
        url: window.location.href,
        title: (document.title || "").slice(0, 100),
        bodyText,
        elements,
      };
    }, query);

    await this.#captureDashboardFrame(workerId, worker, "snapshot");
    const secrets = this.vault.getAllSecretStrings();
    return redactDeep({ ok: true, httpStatus: worker.lastHttpStatus, ...raw }, secrets);
  }

  async click(workerId, ref) {
    const worker = this.workers.get(workerId);
    if (!worker || worker.page.isClosed()) {
      throw new Error(`No open page for worker "${workerId}".`);
    }
    const target = this.vault.getTargetInternal(worker.targetId);
    const loc = worker.page.locator(`[data-pr-ref="${ref}"]`).first();
    const popupPromise = worker.context.waitForEvent("page", { timeout: 1500 }).catch(() => null);
    await loc.click({ timeout: 8000 });
    const popup = await popupPromise;
    if (popup && !popup.isClosed()) {
      try {
        await popup.waitForLoadState("domcontentloaded", { timeout: 6000 });
      } catch {}
      worker.page = popup;
    } else {
      try {
        await worker.page.waitForLoadState("domcontentloaded", { timeout: 5000 });
      } catch {}
    }
    await worker.page.waitForTimeout(350);

    const landedUrl = worker.page.url();
    if (landedUrl && landedUrl !== "about:blank") {
      const check = this.#isDomainAllowedForWorker(worker, target, landedUrl);
      if (!check.allowed) {
        if (check.reason?.startsWith("Cross-domain navigation blocked")) {
          try {
            const landedHost = new URL(landedUrl).hostname.toLowerCase();
            const parts = landedHost.split(".").filter(Boolean);
            const reg = parts.length > 2 ? parts.slice(-2).join(".") : landedHost;
            worker.allowedExtraDomains.add(reg);
          } catch {}
        } else {
          await worker.page.goBack().catch(() => {});
          throw new Error(`Click navigated to disallowed domain and was blocked: ${check.reason}`);
        }
      }
    }

    this.dashboard.recordEvent(workerId, `click ${ref}`);
    await this.#captureDashboardFrame(workerId, worker, `click ${ref}`);
    return this.snapshot(workerId);
  }

  async typeText(workerId, ref, text) {
    const worker = this.workers.get(workerId);
    if (!worker || worker.page.isClosed()) {
      throw new Error(`No open page for worker "${workerId}".`);
    }
    const loc = worker.page.locator(`[data-pr-ref="${ref}"]`).first();
    await loc.fill(String(text));
    this.dashboard.recordEvent(workerId, `type_text ${ref}`);
    await this.#captureDashboardFrame(workerId, worker, `type_text ${ref}`);
    return { ok: true, ref };
  }

  async pressKey(workerId, key) {
    const worker = this.workers.get(workerId);
    if (!worker || worker.page.isClosed()) {
      throw new Error(`No open page for worker "${workerId}".`);
    }
    await worker.page.keyboard.press(key);
    await worker.page.waitForTimeout(350);
    this.dashboard.recordEvent(workerId, `press_key ${key}`);
    await this.#captureDashboardFrame(workerId, worker, `press_key ${key}`);
    return this.snapshot(workerId);
  }

  async fillSecret(workerId, ref, slot, { useTyping = false } = {}) {
    const worker = this.workers.get(workerId);
    if (!worker || worker.page.isClosed()) {
      throw new Error(`No open page for worker "${workerId}".`);
    }
    if (!worker.targetId) {
      throw new Error(`Worker "${workerId}" has no claimed target.`);
    }
    const target = this.vault.getTargetInternal(worker.targetId);

    let secretValue;
    let persistedInWal = false;
    if (slot === "username") {
      secretValue = target.username;
    } else if (slot === "old_password") {
      secretValue = target.oldPassword;
    } else if (slot === "new_password") {
      secretValue = this.vault.ensureCandidatePasswordInternal(target.id);
      persistedInWal = true;
    } else {
      throw new Error(`Invalid secret slot "${slot}". Must be username, old_password, or new_password.`);
    }

    const loc = worker.page.locator(`[data-pr-ref="${ref}"]`).first();
    await loc.evaluate((el, isPw) => {
      if (isPw) {
        el.setAttribute("data-pr-secret", "1");
        if (el.tagName.toLowerCase() === "input" && el.type !== "password") {
          el.type = "password";
        }
      }
    }, slot !== "username");

    if (useTyping) {
      await loc.click({ timeout: 5000 });
      await loc.fill("");
      await loc.pressSequentially(secretValue, { delay: 10 });
      await loc.evaluate((el) => {
        el.dispatchEvent(new Event("input", { bubbles: true }));
        el.dispatchEvent(new Event("change", { bubbles: true }));
        el.dispatchEvent(new Event("blur", { bubbles: true }));
      });
    } else {
      await loc.fill(secretValue);
    }

    this.dashboard.recordEvent(workerId, `fill_secret ${ref} (${slot}) [masked]`);
    await this.#captureDashboardFrame(workerId, worker, `fill_secret ${slot}`);

    return { ok: true, ref, slot, persistedInWal };
  }
}
