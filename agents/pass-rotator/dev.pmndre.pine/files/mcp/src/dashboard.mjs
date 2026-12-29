import http from "node:http";

/**
 * Localhost-only live dashboard (127.0.0.1) showing worker snapshots (passwords masked),
 * rotation counters, event feed, and Pause / Resume / Emergency Stop controls.
 * Never exposes any username or password.
 */
export class LiveDashboard {
  constructor(vault, { preferredPort = 18765 } = {}) {
    this.vault = vault;
    this.preferredPort = preferredPort;
    this.port = null;
    this.server = null;
    this.paused = false;
    this.stopped = false;
    this.workers = new Map(); // workerId -> { targetId, domain, url, lastAction, frameBase64, updatedAt }
    this.events = [];
  }

  get url() {
    return this.port ? `http://127.0.0.1:${this.port}` : null;
  }

  checkControlState() {
    if (this.stopped) {
      throw new Error("EMERGENCY_STOP: Rotation halted by owner from the live dashboard.");
    }
    return { paused: this.paused, stopped: this.stopped };
  }

  recordEvent(workerId, message) {
    this.events.unshift({
      ts: new Date().toISOString(),
      workerId,
      message,
    });
    if (this.events.length > 100) this.events.length = 100;
  }

  updateWorker(workerId, data) {
    const prev = this.workers.get(workerId) || {};
    this.workers.set(workerId, {
      ...prev,
      ...data,
      workerId,
      updatedAt: new Date().toISOString(),
    });
  }

  removeWorker(workerId) {
    this.workers.delete(workerId);
  }

  #buildStatePayload() {
    const workers = [];
    for (const [id, w] of this.workers.entries()) {
      workers.push({
        workerId: id,
        targetId: w.targetId || "",
        domain: w.domain || "",
        url: w.url || "",
        lastAction: w.lastAction || "",
        updatedAt: w.updatedAt || "",
        hasFrame: Boolean(w.frameBase64),
      });
    }
    return {
      dashboardUrl: this.url,
      paused: this.paused,
      stopped: this.stopped,
      summary: this.vault.getSafeSummaryIfUnlocked(),
      workers,
      targets: this.vault.listSafeTargetsIfUnlocked({ limit: 200 }),
      events: this.events.slice(0, 40),
    };
  }

  #renderHtml() {
    return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Pass Rotator — Live Dashboard</title>
  <style>
    :root { color-scheme: dark; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", sans-serif; }
    body { margin: 0; padding: 20px; background: #0b0f14; color: #e6edf3; }
    header { display: flex; align-items: center; justify-content: space-between; gap: 16px; flex-wrap: wrap; border-bottom: 1px solid #21262d; padding-bottom: 14px; margin-bottom: 18px; }
    h1 { margin: 0; font-size: 18px; font-weight: 600; display: flex; align-items: center; gap: 8px; }
    .badge { font-size: 12px; padding: 3px 8px; border-radius: 999px; background: #1f2937; color: #93c5fd; }
    .badge.ok { background: #064e3b; color: #6ee7b7; }
    .badge.warn { background: #78350f; color: #fcd34d; }
    .badge.err { background: #7f1d1d; color: #fca5a5; }
    .controls { display: flex; gap: 8px; }
    button { border: 1px solid #30363d; background: #161b22; color: #e6edf3; padding: 7px 14px; border-radius: 8px; font-size: 13px; cursor: pointer; font-weight: 500; }
    button:hover { background: #21262d; }
    button.stop { border-color: #991b1b; background: #7f1d1d; color: #fecaca; }
    button.stop:hover { background: #991b1b; }
    .stats { display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 18px; }
    .stat { background: #161b22; border: 1px solid #21262d; border-radius: 10px; padding: 10px 14px; min-width: 110px; }
    .stat .k { font-size: 11px; color: #8b949e; text-transform: uppercase; letter-spacing: .04em; }
    .stat .v { font-size: 22px; font-weight: 600; margin-top: 2px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(360px, 1fr)); gap: 14px; margin-bottom: 20px; }
    .card { background: #161b22; border: 1px solid #21262d; border-radius: 12px; overflow: hidden; }
    .card-head { padding: 10px 12px; border-bottom: 1px solid #21262d; font-size: 13px; display: flex; justify-content: space-between; gap: 8px; }
    .card img { display: block; width: 100%; height: 220px; object-fit: cover; object-position: top; background: #010409; }
    .card-foot { padding: 8px 12px; font-size: 12px; color: #8b949e; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .cols { display: grid; grid-template-columns: 2fr 1fr; gap: 16px; }
    @media (max-width: 960px) { .cols { grid-template-columns: 1fr; } }
    table { width: 100%; border-collapse: collapse; font-size: 13px; background: #161b22; border: 1px solid #21262d; border-radius: 10px; overflow: hidden; }
    th, td { padding: 8px 10px; border-bottom: 1px solid #21262d; text-align: left; }
    th { color: #8b949e; font-weight: 500; font-size: 12px; }
    .log { background: #161b22; border: 1px solid #21262d; border-radius: 10px; padding: 10px 12px; max-height: 460px; overflow-y: auto; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
    .log-item { padding: 4px 0; border-bottom: 1px solid #21262d; color: #c9d1d9; }
    .muted { color: #8b949e; }
  </style>
</head>
<body>
  <header>
    <h1>Pass Rotator Live <span id="modeBadge" class="badge ok">RUNNING</span> <span class="badge">100% Local · Secret-Blind</span></h1>
    <div class="controls">
      <button onclick="ctl('pause')">Pause</button>
      <button onclick="ctl('resume')">Resume</button>
      <button class="stop" onclick="ctl('stop')">Emergency Stop</button>
    </div>
  </header>
  <div id="stats" class="stats"></div>
  <div id="workers" class="grid"></div>
  <div class="cols">
    <div>
      <table>
        <thead><tr><th>ID</th><th>Domain</th><th>Status</th><th>Strength</th><th>Reuse</th><th>Reason</th></tr></thead>
        <tbody id="targets"></tbody>
      </table>
    </div>
    <div class="log" id="events"></div>
  </div>
  <script>
    async function ctl(action) {
      await fetch('/api/control/' + action, { method: 'POST' });
      refresh();
    }
    function esc(s) {
      return String(s ?? '').replace(/[&<>"]/g, c => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;' }[c]));
    }
    async function refresh() {
      try {
        const res = await fetch('/api/state');
        const data = await res.json();
        const badge = document.getElementById('modeBadge');
        if (data.stopped) { badge.textContent = 'STOPPED'; badge.className = 'badge err'; }
        else if (data.paused) { badge.textContent = 'PAUSED'; badge.className = 'badge warn'; }
        else { badge.textContent = 'RUNNING'; badge.className = 'badge ok'; }

        const counts = (data.summary && data.summary.counts) || {};
        const keys = ['rotated','in_progress','pending','need_human','invalid_creds','passwordless','uncertain','dead','protected_critical','protected_strong'];
        document.getElementById('stats').innerHTML = keys
          .filter(k => counts[k] || ['rotated','in_progress','pending','need_human'].includes(k))
          .map(k => '<div class="stat"><div class="k">' + esc(k) + '</div><div class="v">' + (counts[k] || 0) + '</div></div>')
          .join('');

        const workersEl = document.getElementById('workers');
        if (!data.workers.length) {
          workersEl.innerHTML = '<div class="card"><div class="card-head"><span>No active browser workers</span><span class="muted">Idle</span></div></div>';
        } else {
          workersEl.innerHTML = data.workers.map(w =>
            '<div class="card">' +
              '<div class="card-head"><strong>' + esc(w.workerId) + ' · ' + esc(w.domain || w.targetId) + '</strong><span class="muted">' + esc(w.lastAction) + '</span></div>' +
              (w.hasFrame ? '<img src="/api/frame/' + encodeURIComponent(w.workerId) + '?t=' + Date.now() + '" />' : '') +
              '<div class="card-foot">' + esc(w.url) + '</div>' +
            '</div>'
          ).join('');
        }

        document.getElementById('targets').innerHTML = (data.targets || []).map(t =>
          '<tr><td>' + esc(t.id) + '</td><td>' + esc(t.domain) + '</td><td>' + esc(t.status) + '</td><td>' + esc(t.strength) + '</td><td>' + esc(t.reuseCount) + 'x</td><td class="muted">' + esc(t.reason) + '</td></tr>'
        ).join('');

        document.getElementById('events').innerHTML = (data.events || []).map(e =>
          '<div class="log-item"><span class="muted">' + esc(e.ts.slice(11, 19)) + ' [' + esc(e.workerId) + ']</span> ' + esc(e.message) + '</div>'
        ).join('');
      } catch {}
    }
    refresh();
    setInterval(refresh, 1500);
  </script>
</body>
</html>`;
  }

  async start() {
    if (this.server) return this.url;

    const handler = (req, res) => {
      const u = new URL(req.url || "/", "http://127.0.0.1");
      if (req.method === "GET" && u.pathname === "/") {
        res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
        res.end(this.#renderHtml());
        return;
      }
      if (req.method === "GET" && u.pathname === "/api/state") {
        res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
        res.end(JSON.stringify(this.#buildStatePayload()));
        return;
      }
      if (req.method === "GET" && u.pathname.startsWith("/api/frame/")) {
        const wid = decodeURIComponent(u.pathname.slice("/api/frame/".length));
        const w = this.workers.get(wid);
        if (!w || !w.frameBase64) {
          res.writeHead(404);
          res.end();
          return;
        }
        const buf = Buffer.from(w.frameBase64, "base64");
        res.writeHead(200, { "content-type": "image/jpeg", "cache-control": "no-store" });
        res.end(buf);
        return;
      }
      if (req.method === "POST" && u.pathname === "/api/control/pause") {
        this.paused = true;
        this.recordEvent("owner", "Paused rotation from dashboard");
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ paused: this.paused, stopped: this.stopped }));
        return;
      }
      if (req.method === "POST" && u.pathname === "/api/control/resume") {
        this.paused = false;
        this.stopped = false;
        this.recordEvent("owner", "Resumed rotation from dashboard");
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ paused: this.paused, stopped: this.stopped }));
        return;
      }
      if (req.method === "POST" && u.pathname === "/api/control/stop") {
        this.stopped = true;
        this.paused = true;
        this.recordEvent("owner", "EMERGENCY STOP triggered from dashboard");
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ paused: this.paused, stopped: this.stopped }));
        return;
      }
      res.writeHead(404);
      res.end("Not found");
    };

    const tryListen = (port) =>
      new Promise((resolve, reject) => {
        const srv = http.createServer(handler);
        srv.once("error", reject);
        srv.listen(port, "127.0.0.1", () => {
          this.server = srv;
          this.port = srv.address().port;
          resolve(this.url);
        });
      });

    for (let offset = 0; offset < 10; offset++) {
      try {
        return await tryListen(this.preferredPort + offset);
      } catch (err) {
        if (err.code !== "EADDRINUSE") throw err;
      }
    }
    return tryListen(0);
  }

  async close() {
    if (!this.server) return;
    await new Promise((resolve) => this.server.close(() => resolve()));
    this.server = null;
    this.port = null;
  }
}
