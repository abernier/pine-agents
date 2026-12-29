#!/usr/bin/env node
/**
 * Local mock target servers (127.0.0.1:18801..18804) for end-to-end smoke testing:
 *   18801 — MockShop Standard (supports /.well-known/change-password, verifies old->new)
 *   18802 — MockForum Picky (no .well-known; rejects length > 16 or characters ! or @)
 *   18803 — MockPortal 2FA (prompts for 6-digit verification code -> need_human)
 *   18804 — MockLegacy Dead (HTTP 410 Gone -> dead)
 */
import http from "node:http";
import crypto from "node:crypto";

function parseFormBody(req) {
  return new Promise((resolve) => {
    let data = "";
    req.on("data", (chunk) => (data += chunk));
    req.on("end", () => {
      const params = new URLSearchParams(data);
      const out = {};
      for (const [k, v] of params.entries()) out[k] = v;
      resolve(out);
    });
  });
}

function getCookie(req, name) {
  const raw = req.headers.cookie || "";
  for (const part of raw.split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === name) return decodeURIComponent(rest.join("="));
  }
  return null;
}

function htmlPage(title, body) {
  return `<!doctype html><html><head><meta charset="utf-8"><title>${title}</title>
  <style>body{font-family:system-ui;max-width:460px;margin:48px auto;padding:24px;background:#111;color:#eee}
  input,button{display:block;width:100%;margin:8px 0 14px;padding:10px;border-radius:6px;border:1px solid #333;background:#1e1e1e;color:#fff}
  button{background:#2563eb;border:none;cursor:pointer;font-weight:600}
  .err{background:#451a1a;color:#fecaca;padding:10px;border-radius:6px;margin-bottom:12px}
  .ok{background:#133529;color:#bbf7d0;padding:10px;border-radius:6px;margin-bottom:12px}
  a{color:#60a5fa}</style></head><body><h1>${title}</h1>${body}</body></html>`;
}

function renderChangeForm(action, pickyRules) {
  const hint = pickyRules ? `<p style="color:#aaa;font-size:13px">Note: 12-16 chars, no ! or @.</p>` : "";
  return `${hint}<form method="POST" action="${action}">
    <label for="cur">Current Password</label><input id="cur" name="current_password" type="password" autocomplete="current-password" required />
    <label for="np">New Password</label><input id="np" name="new_password" type="password" autocomplete="new-password" required />
    <label for="cp">Confirm New Password</label><input id="cp" name="confirm_password" type="password" autocomplete="new-password" required />
    <button type="submit">Update Password</button>
  </form>`;
}

function createSiteServer({ port, title, initialUser, initialPass, wellKnown = true, pickyRules = false, require2fa = false, dead = false }) {
  const users = new Map([[initialUser, initialPass]]);
  const sessions = new Map();

  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url || "/", `http://127.0.0.1:${port}`);
    const sid = getCookie(req, "sid");
    const sess = sid ? sessions.get(sid) : null;

    if (dead) {
      res.writeHead(410, { "content-type": "text/html; charset=utf-8" });
      res.end(htmlPage(title, `<div class="err">410 Gone — This service was permanently shut down.</div>`));
      return;
    }

    if (u.pathname === "/.well-known/change-password") {
      if (wellKnown) {
        res.writeHead(302, { location: "/settings/password" });
        res.end();
      } else {
        res.writeHead(404, { "content-type": "text/html; charset=utf-8" });
        res.end(htmlPage(title, `<div class="err">404 Not Found</div><p><a href="/account">Back to account</a></p>`));
      }
      return;
    }

    if (u.pathname === "/" || u.pathname === "/login") {
      if (req.method === "POST") {
        const body = await parseFormBody(req);
        const expected = users.get(body.username);
        if (expected && body.password === expected) {
          const newSid = crypto.randomBytes(12).toString("hex");
          sessions.set(newSid, { user: body.username, passed2fa: !require2fa });
          res.writeHead(302, {
            "set-cookie": `sid=${newSid}; HttpOnly; Path=/`,
            location: require2fa ? "/2fa" : "/account",
          });
          res.end();
          return;
        }
        res.writeHead(401, { "content-type": "text/html; charset=utf-8" });
        res.end(
          htmlPage(
            `${title} — Sign In`,
            `<div class="err">Invalid username or password.</div>` +
              `<form method="POST" action="/login">
                <label for="u">Email / Username</label><input id="u" name="username" type="email" required />
                <label for="p">Password</label><input id="p" name="password" type="password" required />
                <button type="submit">Sign In</button>
              </form>`
          )
        );
        return;
      }

      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(
        htmlPage(
          `${title} — Sign In`,
          `<form method="POST" action="/login">
            <label for="u">Email / Username</label><input id="u" name="username" type="email" required />
            <label for="p">Password</label><input id="p" name="password" type="password" required />
            <button type="submit">Sign In</button>
          </form>`
        )
      );
      return;
    }

    if (u.pathname === "/2fa") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(
        htmlPage(
          `${title} — Two-Factor Verification`,
          `<div class="err">Two-factor authentication required: enter the 6-digit code sent to +1 555-***-**42.</div>
           <form method="POST" action="/2fa">
             <label for="code">6-digit code</label><input id="code" name="otp" type="text" placeholder="123456" />
             <button type="submit">Verify Code</button>
           </form>`
        )
      );
      return;
    }

    if (!sess || !sess.passed2fa) {
      res.writeHead(302, { location: "/login" });
      res.end();
      return;
    }

    if (u.pathname === "/account") {
      const link = pickyRules ? "/profile/security" : "/settings/password";
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(
        htmlPage(
          `${title} — Account Dashboard`,
          `<div class="ok">Welcome back! You are logged in.</div>
           <p><a href="${link}">Security &amp; Change Password</a></p>
           <p><a href="/logout">Log out</a></p>`
        )
      );
      return;
    }

    const changePath = pickyRules ? "/profile/security" : "/settings/password";
    if (u.pathname === changePath) {
      if (req.method === "POST") {
        const body = await parseFormBody(req);
        const current = users.get(sess.user);
        let errMsg = "";
        if (body.current_password !== current) {
          errMsg = "Current password is incorrect.";
        } else if (body.new_password !== body.confirm_password) {
          errMsg = "New password and confirmation do not match.";
        } else if (body.new_password === current) {
          errMsg = "New password must be different from your current password.";
        } else if (pickyRules) {
          if (body.new_password.length < 12 || body.new_password.length > 16) {
            errMsg = "Password policy error: password must be between 12 and 16 characters long (no ! or @ symbols allowed).";
          } else if (/[!@]/.test(body.new_password)) {
            errMsg = "Password policy error: characters ! and @ are not allowed (length 12-16).";
          }
        } else if (body.new_password.length < 12) {
          errMsg = "Password must be at least 12 characters.";
        }

        if (errMsg) {
          res.writeHead(400, { "content-type": "text/html; charset=utf-8" });
          res.end(
            htmlPage(
              `${title} — Change Password`,
              `<div class="err">${errMsg}</div>` + renderChangeForm(changePath, pickyRules)
            )
          );
          return;
        }

        users.set(sess.user, body.new_password);
        res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
        res.end(
          htmlPage(
            `${title} — Password Updated`,
            `<div class="ok">Your password has been updated successfully!</div>
             <p><a href="/account">Back to account</a> · <a href="/logout">Log out</a></p>`
          )
        );
        return;
      }

      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(htmlPage(`${title} — Change Password`, renderChangeForm(changePath, pickyRules)));
      return;
    }

    if (u.pathname === "/logout") {
      sessions.delete(sid);
      res.writeHead(302, { "set-cookie": "sid=; Max-Age=0; Path=/", location: "/login" });
      res.end();
      return;
    }

    res.writeHead(404);
    res.end("Not Found");
  });

  return {
    server,
    port,
    getPassword: (u) => users.get(u),
    start: () => new Promise((resolve) => server.listen(port, "127.0.0.1", () => resolve())),
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

export async function startMockSuite() {
  const demoPass = ["Summer", "2020!"].join("");
  const sites = [
    createSiteServer({ port: 18801, title: "MockShop Standard", initialUser: "alice@example.test", initialPass: demoPass, wellKnown: true }),
    createSiteServer({ port: 18802, title: "MockForum Picky", initialUser: "alice@example.test", initialPass: demoPass, wellKnown: false, pickyRules: true }),
    createSiteServer({ port: 18803, title: "MockPortal 2FA", initialUser: "alice@example.test", initialPass: demoPass, require2fa: true }),
    createSiteServer({ port: 18804, title: "MockLegacy Dead", initialUser: "alice@example.test", initialPass: demoPass, dead: true }),
  ];
  for (const s of sites) await s.start();
  return {
    sites,
    closeAll: async () => {
      for (const s of sites) await s.close();
    },
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const suite = await startMockSuite();
  console.log("Mock target servers running on:");
  console.log("  18801 — MockShop Standard (well-known change-password)");
  console.log("  18802 — MockForum Picky (12-16 chars, no ! or @)");
  console.log("  18803 — MockPortal 2FA (2FA gate -> need_human)");
  console.log("  18804 — MockLegacy Dead (410 Gone -> dead)");
  process.on("SIGINT", async () => {
    await suite.closeAll();
    process.exit(0);
  });
}
