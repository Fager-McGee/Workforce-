'use strict';
// FM Workforce connector for Claude (MCP over Streamable HTTP, OAuth 2.1 sign-in).
//
// Add it in claude.ai: Settings → Connectors → Add custom connector → https://<app>/mcp
// Each person signs in with their own Workforce login and approves access. Claude then acts as
// that person: every tool runs through the app's own API with a session for that login, so the
// permission grid, payroll lock and Office Manager limits apply exactly as they do in the app.
//
// On the Allow page each person picks "Read only" or "Read and make changes". Write tools (step 2: bids and
// time off) only appear for read-and-write connections; every change is marked "via Claude" in the audit log.
// The older token connector at /api/mcp/<token> (time off) is unchanged.
//
// Endpoints (all outside /api):
//   GET  /.well-known/oauth-protected-resource/mcp      resource metadata (RFC 9728)
//   GET  /.well-known/oauth-authorization-server/oauth  authorization server metadata (RFC 8414, issuer <app>/oauth)
// The root /.well-known/* addresses stay 404 on purpose: the older token connector relies on that.
//   POST /oauth/register    dynamic client registration (RFC 7591) – claude.ai / claude.com / localhost callbacks only
//   GET  /oauth/authorize   sign in + "Allow Claude?" page;  POST /oauth/authorize handles the form
//   POST /oauth/token       authorization_code (PKCE S256 required) and refresh_token grants
//   POST /mcp               MCP JSON-RPC with "Authorization: Bearer <access token>"
const crypto = require('node:crypto');
const http = require('node:http');
const express = require('express');

const ACCESS_TTL = 8 * 3600 * 1000; // access token (and its app session): 8 hours
const REFRESH_TTL = 60 * 864e5; // refresh token: 60 days, rotated on every use
const CODE_TTL = 10 * 60 * 1000;
const PENDING_TTL = 15 * 60 * 1000;
const MCP_VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
// Marks the connector's own calls into the app's API so the audit log can say "via Claude". Random per process,
// so an outside caller can't fake it.
const VIA_SECRET = crypto.randomBytes(24).toString('hex');
const WRITE_SCOPE = 'workforce:write';
const canWrite = (scope) => String(scope || '').split(/\s+/).includes(WRITE_SCOPE);

const sha = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');
const rand = (n = 32) => crypto.randomBytes(n).toString('base64url');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const SCHEMA = `
CREATE TABLE IF NOT EXISTS oauth_clients (
  client_id TEXT PRIMARY KEY,
  client_name TEXT,
  redirect_uris TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS oauth_codes (
  code_hash TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  scope TEXT,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_tokens (
  id INTEGER PRIMARY KEY,
  client_id TEXT NOT NULL,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  access_hash TEXT NOT NULL UNIQUE,
  refresh_hash TEXT UNIQUE,
  session_token TEXT NOT NULL,
  access_expires INTEGER NOT NULL,
  refresh_expires INTEGER NOT NULL,
  client_name TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  last_used_at TEXT
);`;

// Callbacks Claude uses: claude.ai / claude.com (web, desktop, mobile) and localhost (Claude Code).
function redirectAllowed(uri) {
  let u; try { u = new URL(uri); } catch { return false; }
  if (u.hash) return false;
  if (u.protocol === 'https:' && ['claude.ai', 'claude.com'].includes(u.hostname)) return true;
  if (u.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(u.hostname)) return true;
  return false;
}

function mountConnector(app, db, { auth, secureCookies } = {}) {
  db.exec(SCHEMA);
  if (!db.prepare('PRAGMA table_info(oauth_tokens)').all().some((c) => c.name === 'scope')) db.exec("ALTER TABLE oauth_tokens ADD COLUMN scope TEXT NOT NULL DEFAULT 'workforce';");
  const form = express.urlencoded({ extended: false, limit: '32kb' });
  const base = (req) => (process.env.APP_URL ? process.env.APP_URL.replace(/\/+$/, '') : `${req.protocol}://${req.get('host')}`);
  const cors = (res) => res.set({ 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Authorization, Content-Type, MCP-Protocol-Version, Mcp-Session-Id', 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', 'Access-Control-Expose-Headers': 'WWW-Authenticate, Mcp-Session-Id' });
  const noStore = (res) => res.set({ 'Cache-Control': 'no-store', Pragma: 'no-cache' });

  // ---- discovery ----
  const resourceMeta = (req) => ({
    resource: `${base(req)}/mcp`,
    authorization_servers: [`${base(req)}/oauth`],
    bearer_methods_supported: ['header'],
    scopes_supported: ['workforce', WRITE_SCOPE],
    resource_name: 'FM Workforce',
  });
  const asMeta = (req) => ({
    issuer: `${base(req)}/oauth`,
    authorization_endpoint: `${base(req)}/oauth/authorize`,
    token_endpoint: `${base(req)}/oauth/token`,
    registration_endpoint: `${base(req)}/oauth/register`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: ['none'],
    scopes_supported: ['workforce', WRITE_SCOPE],
  });
  for (const p of ['/.well-known/oauth-protected-resource/mcp', '/mcp/.well-known/oauth-protected-resource']) {
    app.options(p, (_q, res) => { cors(res); res.status(204).end(); });
    app.get(p, (req, res) => { cors(res); res.json(resourceMeta(req)); });
  }
  for (const p of ['/.well-known/oauth-authorization-server/oauth', '/.well-known/openid-configuration/oauth', '/oauth/.well-known/oauth-authorization-server', '/oauth/.well-known/openid-configuration']) {
    app.options(p, (_q, res) => { cors(res); res.status(204).end(); });
    app.get(p, (req, res) => { cors(res); res.json(asMeta(req)); });
  }

  // ---- dynamic client registration ----
  app.options('/oauth/register', (_q, res) => { cors(res); res.status(204).end(); });
  app.post('/oauth/register', (req, res) => {
    cors(res); noStore(res);
    const b = req.body || {};
    const uris = Array.isArray(b.redirect_uris) ? b.redirect_uris.map(String) : [];
    if (!uris.length || uris.length > 10) return res.status(400).json({ error: 'invalid_redirect_uri', error_description: 'Send redirect_uris.' });
    const badUri = uris.find((u) => !redirectAllowed(u));
    if (badUri) return res.status(400).json({ error: 'invalid_redirect_uri', error_description: `Only Claude callbacks are accepted (claude.ai, claude.com or localhost): ${badUri}` });
    const id = `fmw_${rand(18)}`;
    const name = String(b.client_name || 'Claude').slice(0, 100);
    db.prepare('INSERT INTO oauth_clients (client_id, client_name, redirect_uris) VALUES (?, ?, ?)').run(id, name, JSON.stringify(uris));
    res.status(201).json({ client_id: id, client_id_issued_at: Math.floor(Date.now() / 1000), client_name: name, redirect_uris: uris,
      token_endpoint_auth_method: 'none', grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'] });
  });
  const clientOf = (id) => {
    const c = db.prepare('SELECT * FROM oauth_clients WHERE client_id = ?').get(String(id || ''));
    if (c) c.uris = JSON.parse(c.redirect_uris);
    return c;
  };

  // ---- authorize: sign in, then "Allow Claude?" ----
  const pending = new Map(); // id -> { params, expires }
  const loginTries = new Map();
  const userFromCookie = (req) => {
    const tok = (String(req.headers.cookie || '').split(';').map((x) => x.trim()).find((x) => x.startsWith(`${auth.COOKIE}=`)) || '').slice(auth.COOKIE.length + 1);
    if (!tok) return null;
    return db.prepare(`SELECT u.id, u.name, u.username FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.token = ? AND s.expires_at > ? AND u.active = 1`).get(decodeURIComponent(tok), new Date().toISOString()) || null;
  };
  const page = (res, title, body, status = 200) => {
    noStore(res);
    res.set({ 'X-Frame-Options': 'DENY', 'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https://claude.ai https://claude.com http://localhost:* http://127.0.0.1:*; frame-ancestors 'none'" });
    res.status(status).type('html').send(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)} – FM Workforce</title>
<style>body{margin:0;font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#f3f3f3;color:#222}
.top{background:#F15A22;height:6px}.box{max-width:440px;margin:48px auto;background:#fff;border-radius:10px;padding:28px 28px 24px;box-shadow:0 2px 12px rgba(0,0,0,.08)}
h1{font-size:20px;margin:0 0 6px}.sub{color:#666;font-size:14px;margin:0 0 18px;line-height:1.45}label{display:block;font-size:13px;font-weight:600;margin:12px 0 4px}
input[type=text],input[type=password]{width:100%;box-sizing:border-box;padding:10px;border:1px solid #ccc;border-radius:6px;font-size:15px}
.acts{display:flex;gap:10px;margin-top:20px}button{font-size:15px;padding:10px 18px;border-radius:6px;border:1px solid #F15A22;cursor:pointer}
.go{background:#F15A22;color:#fff}.no{background:#fff;color:#F15A22}.err{background:#fdecea;color:#a12a1a;padding:10px;border-radius:6px;font-size:14px;margin-bottom:10px}
.opt{display:flex;gap:10px;align-items:flex-start;font-weight:400;border:1px solid #ddd;border-radius:8px;padding:10px 12px;margin:8px 0;cursor:pointer}.opt small{color:#666;line-height:1.4}.opt input{margin-top:4px}
ul{padding-left:18px;font-size:14px;line-height:1.5;color:#333}.brand{font-weight:800;letter-spacing:.12em;color:#F15A22;font-size:12px;margin-bottom:12px}</style></head>
<body><div class="top"></div><div class="box"><div class="brand">FAGER-MCGEE WORKFORCE</div>${body}</div></body></html>`);
  };
  const loginPage = (res, pid, err) => page(res, 'Sign in', `<h1>Sign in to connect Claude</h1>
    <p class="sub">Claude is asking to connect to FM Workforce. Sign in with your Workforce login first.</p>
    ${err ? `<div class="err">${esc(err)}</div>` : ''}
    <form method="post" action="/oauth/authorize"><input type="hidden" name="req" value="${esc(pid)}"><input type="hidden" name="action" value="login">
    <label for="u">Username</label><input id="u" type="text" name="username" autocomplete="username" required autofocus>
    <label for="p">Password</label><input id="p" type="password" name="password" autocomplete="current-password" required>
    <div class="acts"><button class="go" type="submit">Sign in</button></div></form>`, err ? 401 : 200);
  const consentPage = (res, pid, user, client) => page(res, 'Allow Claude', `<h1>Allow Claude to use FM Workforce?</h1>
    <p class="sub">Signed in as <b>${esc(user.name)}</b> (${esc(user.username)}). ${esc(client.client_name || 'Claude')} will act as you, with the same access you have in the app.</p>
    <ul><li>Read the schedule, projects, crew list, time off, bid board and hours – only what your login can see.</li>
    <li>Access lasts until you disconnect it in Claude, or your login is turned off.</li></ul>
    <form method="post" action="/oauth/authorize"><input type="hidden" name="req" value="${esc(pid)}">
    <label class="opt"><input type="radio" name="access" value="write" checked> <span><b>Read and make changes</b><br><small>Add and update bids, Go / No-Go, bid results and time off – only what your login is allowed to change. Claude asks you before each change, and every change is marked "via Claude" in the log. It can't delete anything.</small></span></label>
    <label class="opt"><input type="radio" name="access" value="read"> <span><b>Read only</b><br><small>Claude can look things up but not change anything.</small></span></label>
    <div class="acts"><button class="go" type="submit" name="action" value="allow">Allow</button><button class="no" type="submit" name="action" value="deny">Cancel</button></div></form>`);
  const errorPage = (res, msg, status = 400) => page(res, 'Cannot connect', `<h1>Can't connect Claude</h1><div class="err">${esc(msg)}</div>
    <p class="sub">Try adding the connector again in Claude. If it keeps happening, ask the Workforce Manager.</p>`, status);

  function sweep() {
    const now = Date.now();
    for (const [k, v] of pending) if (v.expires < now) pending.delete(k);
    db.prepare('DELETE FROM oauth_codes WHERE expires_at < ?').run(now);
  }

  app.get('/oauth/authorize', (req, res) => {
    sweep();
    const q = req.query;
    const client = clientOf(q.client_id);
    if (!client) return errorPage(res, 'This Claude connection is not registered. Add the connector again.');
    const redirect = String(q.redirect_uri || (client.uris.length === 1 ? client.uris[0] : ''));
    if (!client.uris.includes(redirect)) return errorPage(res, 'The return address does not match this connection.');
    const back = (params) => { const u = new URL(redirect); for (const [k, v] of Object.entries(params)) if (v != null) u.searchParams.set(k, v); return res.redirect(302, u.toString()); };
    if (q.response_type !== 'code') return back({ error: 'unsupported_response_type', state: q.state });
    if (!q.code_challenge || q.code_challenge_method !== 'S256') return back({ error: 'invalid_request', error_description: 'PKCE (S256) is required.', state: q.state });
    const pid = rand(24);
    pending.set(pid, { expires: Date.now() + PENDING_TTL, client_id: client.client_id, redirect, state: q.state, challenge: String(q.code_challenge), scope: String(q.scope || 'workforce') });
    const user = userFromCookie(req);
    return user ? consentPage(res, pid, user, client) : loginPage(res, pid);
  });

  app.post('/oauth/authorize', form, (req, res) => {
    sweep();
    const b = req.body || {};
    const p = pending.get(String(b.req || ''));
    if (!p) return errorPage(res, 'This sign-in page expired. Go back to Claude and connect again.');
    const client = clientOf(p.client_id);
    if (!client) return errorPage(res, 'This Claude connection is not registered. Add the connector again.');
    const back = (params) => { pending.delete(String(b.req)); const u = new URL(p.redirect); for (const [k, v] of Object.entries(params)) if (v != null) u.searchParams.set(k, v); return res.redirect(302, u.toString()); };
    if (b.action === 'login') {
      const username = String(b.username || '').trim().slice(0, 100);
      const key = `${req.ip}|${username.toLowerCase()}`;
      const a = loginTries.get(key) || { n: 0, until: 0 };
      if (a.until > Date.now()) return loginPage(res, b.req, 'Too many attempts. Try again in a few minutes.');
      const u = username && db.prepare('SELECT * FROM users WHERE username = ? AND active = 1').get(username);
      if (!u || !auth.verifyPassword(String(b.password || ''), u.password_hash)) {
        a.n += 1; if (a.n >= 8) { a.until = Date.now() + 5 * 60e3; a.n = 0; } loginTries.set(key, a);
        return loginPage(res, b.req, 'Wrong username or password.');
      }
      loginTries.delete(key);
      const token = auth.createSession(db, u.id);
      res.set('Set-Cookie', auth.cookieHeader(token, req.secure || secureCookies));
      return consentPage(res, b.req, u, client);
    }
    const user = userFromCookie(req);
    if (!user) return loginPage(res, b.req, 'Please sign in first.');
    if (b.action === 'deny') return back({ error: 'access_denied', state: p.state });
    if (b.action !== 'allow') return errorPage(res, 'Unknown action.');
    const code = rand(32);
    db.prepare('INSERT INTO oauth_codes (code_hash, client_id, user_id, redirect_uri, code_challenge, scope, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
      .run(sha(code), p.client_id, user.id, p.redirect, p.challenge, b.access === 'read' ? 'workforce' : `workforce ${WRITE_SCOPE}`, Date.now() + CODE_TTL);
    return back({ code, state: p.state, iss: `${base(req)}/oauth` });
  });

  // ---- token ----
  function issue(clientId, userId, clientName, scope) {
    const access = rand(32); const refresh = rand(32); const session = crypto.randomBytes(32).toString('hex');
    const now = Date.now();
    db.prepare('INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)').run(session, userId, new Date(now + ACCESS_TTL).toISOString());
    const sc = canWrite(scope) ? `workforce ${WRITE_SCOPE}` : 'workforce';
    db.prepare(`INSERT INTO oauth_tokens (client_id, user_id, access_hash, refresh_hash, session_token, access_expires, refresh_expires, client_name, scope)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(clientId, userId, sha(access), sha(refresh), session, now + ACCESS_TTL, now + REFRESH_TTL, clientName || null, sc);
    return { access_token: access, token_type: 'Bearer', expires_in: Math.floor(ACCESS_TTL / 1000), refresh_token: refresh, scope: sc };
  }
  const dropToken = (row) => {
    db.prepare('DELETE FROM sessions WHERE token = ?').run(row.session_token);
    db.prepare('DELETE FROM oauth_tokens WHERE id = ?').run(row.id);
  };
  app.options('/oauth/token', (_q, res) => { cors(res); res.status(204).end(); });
  app.post('/oauth/token', form, (req, res) => {
    cors(res); noStore(res);
    const b = req.body || {};
    const fail = (error, desc, status = 400) => res.status(status).json({ error, error_description: desc });
    const client = clientOf(b.client_id);
    if (!client) return fail('invalid_client', 'Unknown client.', 401);
    if (b.grant_type === 'authorization_code') {
      const row = db.prepare('SELECT * FROM oauth_codes WHERE code_hash = ?').get(sha(b.code || ''));
      if (row) db.prepare('DELETE FROM oauth_codes WHERE code_hash = ?').run(row.code_hash); // single use
      if (!row || row.expires_at < Date.now() || row.client_id !== client.client_id) return fail('invalid_grant', 'The sign-in code is invalid or expired.');
      if (b.redirect_uri && b.redirect_uri !== row.redirect_uri) return fail('invalid_grant', 'redirect_uri does not match.');
      const verifier = String(b.code_verifier || '');
      const want = crypto.createHash('sha256').update(verifier).digest('base64url');
      if (!verifier || want !== row.code_challenge) return fail('invalid_grant', 'PKCE check failed.');
      const u = db.prepare('SELECT id FROM users WHERE id = ? AND active = 1').get(row.user_id);
      if (!u) return fail('invalid_grant', 'That login is turned off.');
      return res.json(issue(client.client_id, u.id, client.client_name, row.scope));
    }
    if (b.grant_type === 'refresh_token') {
      const row = db.prepare('SELECT * FROM oauth_tokens WHERE refresh_hash = ?').get(sha(b.refresh_token || ''));
      if (!row || row.client_id !== client.client_id || row.refresh_expires < Date.now()) return fail('invalid_grant', 'Sign in to FM Workforce again.');
      const u = db.prepare('SELECT id FROM users WHERE id = ? AND active = 1').get(row.user_id);
      dropToken(row); // rotate
      if (!u) return fail('invalid_grant', 'That login is turned off.');
      return res.json(issue(client.client_id, u.id, row.client_name, row.scope));
    }
    return fail('unsupported_grant_type', 'Use authorization_code or refresh_token.');
  });

  // ---- MCP ----
  const tokenRow = (req) => {
    const m = /^Bearer\s+(.+)$/i.exec(req.get('authorization') || '');
    if (!m) return null;
    const row = db.prepare(`SELECT t.*, u.name AS user_name FROM oauth_tokens t JOIN users u ON u.id = t.user_id
      WHERE t.access_hash = ? AND u.active = 1`).get(sha(m[1].trim()));
    if (!row || row.access_expires < Date.now()) return null;
    return row;
  };
  const challenge = (req, res, desc) => {
    cors(res);
    res.set('WWW-Authenticate', `Bearer resource_metadata="${base(req)}/.well-known/oauth-protected-resource/mcp", error="invalid_token", error_description="${desc}"`);
    return res.status(401).json({ error: 'invalid_token', error_description: desc });
  };

  // Run a read through the app's own API as the signed-in user (same permission checks as the app).
  function appGet(req, row, path) { return appCall(req, row, 'GET', path); }
  function appCall(req, row, method, path, body) {
    const payload = body === undefined ? null : Buffer.from(JSON.stringify(body));
    return new Promise((resolve, reject) => {
      const headers = { cookie: `${auth.COOKIE}=${row.session_token}`, 'x-via-claude': VIA_SECRET, accept: 'application/json' };
      if (payload) { headers['content-type'] = 'application/json'; headers['content-length'] = payload.length; }
      const r = http.request({ host: '127.0.0.1', port: req.socket.localPort, path: `/api${path}`, method, headers }, (resp) => {
        let data = ''; resp.setEncoding('utf8');
        resp.on('data', (c) => { data += c; });
        resp.on('end', () => {
          let json = null; try { json = JSON.parse(data); } catch { /* not json */ }
          if (resp.statusCode >= 400) return reject(new Error((json && json.error) || `The app answered ${resp.statusCode}.`));
          resolve(json);
        });
      });
      r.on('error', reject); if (payload) r.write(payload); r.end();
    });
  }

  const monday = (d) => { const x = new Date(`${d}T12:00:00Z`); x.setUTCDate(x.getUTCDate() - ((x.getUTCDay() + 6) % 7)); return x.toISOString().slice(0, 10); };
  const todayCt = () => new Intl.DateTimeFormat('en-CA', { timeZone: 'America/Chicago', year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date());
  const isDate = (s) => /^\d{4}-\d{2}-\d{2}$/.test(String(s || ''));
  const nm = (x) => `${x.first_name || ''} ${x.last_name || ''}`.trim();
  const RO = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };
  const obj = (props, req = []) => ({ type: 'object', properties: props, required: req, additionalProperties: false });

  const TOOLS = [
    { name: 'whoami', title: 'Who am I', description: 'The Workforce login Claude is acting as: name, role and the access level for each tool (0 none, 1 read only, 2 standard, 3 admin).',
      inputSchema: obj({}), annotations: RO,
      run: async (req, row) => { const me = (await appGet(req, row, '/me')).user; return { name: me.name, username: me.username, role: me.role, permissions: me.perm }; } },
    { name: 'get_schedule', title: 'Get the crew schedule', description: 'The field schedule for one Monday–Sunday week: who is on which job each day with planned hours and approval status, open crew requests, approved time off, union holidays and totals.',
      inputSchema: obj({ week_of: { type: 'string', description: 'Any date in the week, YYYY-MM-DD. Default this week.' }, project: { type: 'string', description: 'Optional job number or part of the project name to narrow the result.' } }), annotations: RO,
      run: async (req, row, a) => {
        const start = monday(isDate(a.week_of) ? a.week_of : todayCt());
        const d = await appGet(req, row, `/schedule?start=${start}`);
        const f = String(a.project || '').toLowerCase();
        const keep = (x) => !f || String(x.job_number || '').toLowerCase().includes(f) || String(x.project_name || '').toLowerCase().includes(f);
        return {
          week: { start: d.days[0], end: d.days[6] }, days: d.days, holidays: d.holidays || {},
          assignments: d.assignments.filter(keep).map((x) => ({ date: x.work_date, job: x.job_number, project: x.project_name, name: nm(x), trade: x.trade || null, hours: x.planned_hours, task: x.task || null, approval: x.approval_status, status: x.status })),
          open_requests: (d.slots || []).filter((s) => s.status === 'open').filter(keep).map((s) => ({ date: s.work_date, job: s.job_number, project: s.project_name, trade: s.trade, hours: s.planned_hours })),
          time_off: (d.time_off || []).map((t) => ({ date: t.off_date, name: nm(t), type: t.reason || null, hours: t.hours ?? null })),
          totals: { hours: d.totals.hours, by_day: d.totals.by_day },
        };
      } },
    { name: 'get_projects', title: 'Get projects', description: 'Projects with job number, status, site address, superintendent, project manager, budget hours and hours to date.',
      inputSchema: obj({ include_closed: { type: 'boolean', description: 'Include completed / closed jobs. Default false.' } }), annotations: RO,
      run: async (req, row, a) => (await appGet(req, row, `/projects${a.include_closed ? '?all=1' : ''}`)).map((p) => ({
        id: p.id, job: p.job_number, name: p.name, status: p.status, address: p.address || null, superintendent: p.superintendent_name || null, project_manager: p.project_manager_name || null,
        budget_hours: p.total_budget_hours ?? p.budget_hours ?? null, hours_to_date: p.hours_to_date ?? null, start: p.start_date || null, end: p.end_date || null })) },
    { name: 'get_crew', title: 'Get the crew list', description: 'Active employees with type (union, general foreman, superintendent, project manager, office staff), trade, classification and department. No contact details or pay.',
      inputSchema: obj({ trade: { type: 'string', description: 'Optional trade to filter by, e.g. Carpenter.' } }), annotations: RO,
      run: async (req, row, a) => {
        const me = (await appGet(req, row, '/me')).user;
        if (!((me.perm || {}).employees >= 1)) throw new Error('Your login does not have access to the employee list.');
        const t = String(a.trade || '').toLowerCase();
        return (await appGet(req, row, '/employees')).filter((e) => !t || String(e.trade || '').toLowerCase().includes(t))
          .map((e) => ({ id: e.id, name: nm(e), type: e.employee_type, trade: e.trade || null, classification: e.classification || null, department: e.department || null }));
      } },
    { name: 'get_time_off', title: 'Get time off', description: 'Approved time off for everyone in a date range (at most about two months), with union holidays.',
      inputSchema: obj({ start: { type: 'string', description: 'YYYY-MM-DD. Default today.' }, end: { type: 'string', description: 'YYYY-MM-DD. Default start + 30 days; at most 62 days after start.' } }), annotations: RO,
      run: async (req, row, a) => {
        const start = isDate(a.start) ? a.start : todayCt();
        const end = isDate(a.end) ? a.end : new Date(new Date(`${start}T12:00:00Z`).getTime() + 30 * 864e5).toISOString().slice(0, 10);
        const d = await appGet(req, row, `/leave/calendar?start=${start}&end=${end}`);
        return { start, end, holidays: d.holidays, days: d.days.map((x) => ({ date: x.off_date, name: nm(x), type: x.reason || null, department: x.department || null, employee_type: x.employee_type })) };
      } },
    { name: 'get_bids', title: 'Get bids', description: 'Bid board: open bids on the schedule, possible bids waiting on Go / No-Go, or past results. Returns a summary per bid; use get_bid for the full record.',
      inputSchema: obj({ view: { type: 'string', enum: ['open', 'leads', 'results', 'passed', 'all'], description: 'open = on the bid schedule (default); leads = waiting on Go / No-Go; results = submitted / won / lost; passed = no-bid; all.' },
        from: { type: 'string', description: 'Bid date on or after, YYYY-MM-DD.' }, to: { type: 'string', description: 'Bid date on or before, YYYY-MM-DD.' }, search: { type: 'string', description: 'Text in project, owner, architect, SIBA job #, CDB project # or source reference.' } }), annotations: RO,
      run: async (req, row, a) => {
        const list = (await appGet(req, row, '/estimating/store/bids')).map((r) => Object.assign({}, r.data, { id: r.id, folder: (r.data && r.data.id) || null }));
        const RESULT = new Set(['Submitted', 'Won', 'Lost', 'No award', 'Cancelled', 'Rebid']);
        const view = a.view || 'open'; const s = String(a.search || '').toLowerCase();
        const pick = (b) => {
          const st = b.status || 'Not started';
          if (view === 'leads' && st !== 'Lead') return false;
          if (view === 'passed' && st !== 'Passed') return false;
          if (view === 'results' && !RESULT.has(st)) return false;
          if (view === 'open' && (st === 'Lead' || st === 'Passed' || RESULT.has(st))) return false;
          if (isDate(a.from) && !(b.bid_date >= a.from)) return false;
          if (isDate(a.to) && !(b.bid_date && b.bid_date <= a.to)) return false;
          if (s && ![b.project, b.owner, b.architect, b.siba_job, b.cdb_project, b.source_ref].some((x) => String(x || '').toLowerCase().includes(s))) return false;
          return true;
        };
        return list.filter(pick).sort((x, y) => String(x.bid_date || '9').localeCompare(String(y.bid_date || '9'))).slice(0, 200).map((b) => ({
          id: b.id, project: b.project, owner: b.owner || null, architect: b.architect || null, location: b.location || null, sector: b.sector || null, delivery: b.delivery || null,
          bid_date: b.bid_date || null, bid_time: b.bid_time || null, status: b.status, rom: b.rom ?? b.published_ceiling ?? null,
          estimators: Array.isArray(b.team) ? b.team : (b.estimator ? [b.estimator] : []), decision: b.decision || null,
          our_bid: b.res_our_bid ?? null, low_bid: b.res_low ?? null, low_bidder: b.res_low_bidder || null, place: b.res_rank ?? null, bidders: b.res_bidders ?? null,
          source: b.source || null, siba_job: b.siba_job || null, cdb_project: b.cdb_project || null, source_ref: b.source_ref || null }));
      } },
    { name: 'get_bid', title: 'Get one bid', description: 'The full bid record by id: details, scorecard ratings and notes, Go / No-Go decision, every bidder and amount, alternates, and notes.',
      inputSchema: obj({ id: { type: 'string', description: 'Bid id from get_bids.' } }, ['id']), annotations: RO,
      run: async (req, row, a) => {
        const r = await appGet(req, row, `/estimating/store/bids/${encodeURIComponent(String(a.id || ''))}`);
        if (!r || !r.data) throw new Error('No bid with that id.');
        return Object.assign({}, r.data, { id: r.id, folder: r.data.id || null });
      } },
    { name: 'get_hours', title: 'Get hours (scheduled vs verified)', description: 'Verify Hours for one payroll week: each person per job and day with scheduled hours, verified hours and status. Needs Verify Hours access.',
      inputSchema: obj({ week_of: { type: 'string', description: 'Any date in the payroll week, YYYY-MM-DD. Default this week.' } }), annotations: RO,
      run: async (req, row, a) => {
        const d = await appGet(req, row, `/verification?start=${isDate(a.week_of) ? a.week_of : todayCt()}`);
        return { start: d.start, end: d.end, rows: (d.rows || []).map((x) => ({ date: x.work_date, job: x.job_number, project: x.project_name, name: nm(x), scheduled: x.planned_hours, verified: x.actual_hours ?? null, status: x.status, source: x.source || 'schedule' })) };
      } },
  ];
  // ---- write tools (read-and-write connections only) ----
  const RW = { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false };
  const RATINGS = ['territory', 'size', 'sector', 'capacity', 'risk', 'odds'];
  const RESULT_OUT = ['Submitted', 'Won', 'Lost', 'No award', 'Cancelled', 'Rebid'];
  const isUs = (n) => /fager|\bfmc\b|\bfm\b/i.test(n || '');
  const safeId = (s) => String(s || '').replace(/[^A-Za-z0-9_\-.~:@+]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 80);
  const money = (v) => { if (v == null || v === '') return null; const n = Number(String(v).replace(/[$,\s]/g, '')); if (!Number.isFinite(n)) throw new Error(`Not a dollar amount: ${v}`); return Math.round(n * 100) / 100; };
  const getBid = async (req, row, id) => { const r = await appGet(req, row, `/estimating/store/bids/${encodeURIComponent(String(id || ''))}`); if (!r || !r.data) throw new Error('No bid with that id. Use get_bids to find it.'); return r.data; };
  const patchBid = (req, row, id, patch) => appCall(req, row, 'PATCH', `/estimating/store/bids/${encodeURIComponent(String(id))}`, patch);
  const meName = async (req, row) => (await appGet(req, row, '/me')).user.name;
  const BID_FIELDS = {
    project: { type: 'string' }, owner: { type: 'string' }, architect: { type: 'string', description: 'Firm (city) – contact' }, location: { type: 'string', description: 'City, ST' },
    sector: { type: 'string', enum: ['Public – CDB', 'Public – K-12', 'Public – Higher Ed (non-CDB)', 'Public – Municipal/County', 'Healthcare – Hospital', 'Healthcare – Medical Office/Clinic', 'Private – Industrial', 'Private – Commercial', 'Private – Religious'] },
    delivery: { type: 'string', enum: ['Public hard bid', 'Private invite bid', 'Negotiated', 'Design-build', 'Budget / precon'] },
    bid_date: { type: 'string', description: 'YYYY-MM-DD' }, bid_time: { type: 'string', description: 'e.g. 2:00 PM' }, rom: { type: 'number', description: 'Rough order of magnitude, dollars' },
    bid_opening: { type: 'string' }, submit_method: { type: 'string' }, bid_security: { type: 'string' }, prebid: { type: 'string' }, description: { type: 'string' }, notes: { type: 'string' },
  };
  // Where a lead came from, so the nightly bid scan can match it exactly next time and the card shows it.
  const SOURCE_FIELDS = {
    siba_job: { type: 'string', description: 'SIBA job number, e.g. 2026-0982 (from the SIBA Nightly Update).' },
    cdb_project: { type: 'string', description: 'CDB project number, e.g. 810-006-007.' },
    source_ref: { type: 'string', description: 'Any other reference, e.g. "The Southern 2026-12-14 legal notice".' },
    planholders: { type: 'string', description: 'Who has pulled plans, GCs first, e.g. "GC: Evrard; Brockman. Subs: …"' },
    flags: { type: 'string', description: 'Short warnings, e.g. "Roofing only – typically pass"' },
    county: { type: 'string' },
  };
  const cleanSource = (a) => {
    const out = {};
    for (const [k, key] of [['siba_job', 'siba_job'], ['cdb_project', 'cdb_project'], ['source_ref', 'source_ref'], ['planholders', 'planholders'], ['flags', 'siba_flags'], ['county', 'county']]) {
      if (a[k] === undefined) continue;
      out[key] = String(a[k] ?? '').trim().slice(0, k === 'planholders' ? 2000 : 200);
    }
    return out;
  };
  const cleanFields = (a) => {
    const out = {};
    for (const k of Object.keys(BID_FIELDS)) {
      if (a[k] === undefined) continue;
      if (k === 'rom') { out.rom = money(a.rom); continue; }
      if (k === 'bid_date' && a.bid_date && !isDate(a.bid_date)) throw new Error('bid_date must be YYYY-MM-DD.');
      const v = String(a[k] ?? '').trim();
      if (BID_FIELDS[k].enum && v && !BID_FIELDS[k].enum.includes(v)) throw new Error(`${k} must be one of: ${BID_FIELDS[k].enum.join(', ')}.`);
      out[k] = v.slice(0, k === 'description' || k === 'notes' ? 4000 : 300);
    }
    return out;
  };
  // Same scoring as the Go / No-Go page.
  function scoreOf(cfg, ratings) {
    const R = { good: 1, ok: 0.5, poor: 0 }; let earned = 0, total = 0, rated = 0, gate = null, worst = null;
    cfg.questions.forEach((q) => { const w = Number(q.weight) || 0; total += w; if (!(ratings[q.key] in R)) return; rated++; const v = R[ratings[q.key]]; earned += w * v; if (q.gate && ratings[q.key] === 'poor' && !gate) gate = q; const lost = w * (1 - v); if (lost > 0 && (!worst || lost > worst.lost)) worst = { q, lost }; });
    const score = total ? Math.round((earned / total) * 100) : 0; const complete = rated === cfg.questions.length;
    const suggestion = gate ? 'no_go' : complete ? (score >= cfg.go_at ? 'go' : score >= cfg.review_at ? 'review' : 'no_go') : null;
    return { score, rated, of: cfg.questions.length, suggestion, reason: (gate || (worst && worst.q) || {}).reason || null };
  }
  const WRITE_TOOLS = [
    { name: 'add_possible_bid', title: 'Add a possible bid', description: 'Add a job to Go / No-Go as a possible bid (status Lead), waiting on a Go / No-Go decision. Needs Standard on Go / No-Go.',
      inputSchema: obj(Object.assign({}, BID_FIELDS, { source: { type: 'string', description: 'How we heard about it, e.g. "SIBA / plan room", "Public ad", "bids@ invite", "Owner or architect call".' } }, SOURCE_FIELDS), ['project']), annotations: RW,
      run: async (req, row, a) => {
        const f = cleanFields(a); if (!f.project) throw new Error('Give the project name.');
        const src = cleanSource(a);
        const exists = async (x) => !!(await appGet(req, row, `/estimating/store/bids/${encodeURIComponent(x)}`)).data;
        // A SIBA job or CDB project gets a fixed id (SIBA-<job>, as the CSV import uses), so it can't be added twice.
        const fixed = src.siba_job ? `SIBA-${safeId(src.siba_job)}` : src.cdb_project ? `CDB-${safeId(src.cdb_project)}` : null;
        if (fixed && await exists(fixed)) throw new Error(`Already on the board as ${fixed}. Use update_bid to change it.`);
        let id = fixed || safeId(f.project.toUpperCase()).slice(0, 40) || 'BID';
        if (!fixed && await exists(id)) id = `${id.slice(0, 32)}-${Date.now().toString(36).slice(-6)}`;
        const doc = Object.assign({ id: '', project: f.project, owner: '', architect: '', bid_opening: '', location: '', sector: '', delivery: '', bid_date: '', bid_time: '', submit_method: '', published_ceiling: null, value_label: '', rom: null,
          bid_security: '', labor: '', prebid: '', status: 'Lead', key_risk: '', source_doc: '', team: [], estimator: '', notes: '', description: '', folder_name: '', folder_uri: '', added_at: new Date().toISOString(), scorecard: { ratings: {} } },
        f, src, { status: 'Lead', source: String(a.source || '').slice(0, 100), added_via: 'Claude' });
        await appCall(req, row, 'PUT', `/estimating/store/bids/${encodeURIComponent(id)}`, doc);
        return { ok: true, id, project: doc.project, status: 'Lead', message: `Added "${doc.project}" to Go / No-Go.` };
      } },
    { name: 'update_bid', title: 'Update a bid', description: 'Change details on a bid (owner, architect, dates, ROM, sector, notes, estimators, status). Only the fields you send change. For Go / No-Go use decide_bid; for results use log_bid_results.',
      inputSchema: obj(Object.assign({ id: { type: 'string', description: 'Bid id from get_bids.' } }, BID_FIELDS, {
        status: { type: 'string', enum: ['Lead', 'Not started', 'In progress', 'Submitted'], description: 'Working status. Won / Lost etc. go through log_bid_results; No-Go through decide_bid.' },
        estimators: { type: 'array', items: { type: 'string' }, description: 'Estimator names (replaces the list).' },
        add_note: { type: 'string', description: 'A dated line added to the lead notes shown on the card, e.g. "Addendum 2: bid date moved to 1/20".' } }, SOURCE_FIELDS), ['id']), annotations: RW,
      run: async (req, row, a) => {
        const cur = await getBid(req, row, a.id);
        const patch = cleanFields(a);
        if (a.status !== undefined) { if (!['Lead', 'Not started', 'In progress', 'Submitted'].includes(a.status)) throw new Error('Use decide_bid for No-Go and log_bid_results for Won / Lost / No award.'); patch.status = a.status; }
        if (Array.isArray(a.estimators)) { patch.team = a.estimators.map((x) => String(x).trim()).filter(Boolean).slice(0, 10); patch.estimator = patch.team[0] || ''; }
        Object.assign(patch, cleanSource(a));
        const note = String(a.add_note || '').trim().slice(0, 500);
        if (note) { const line = `${todayCt().slice(5).replace('-', '/')}: ${note}`; if (!String(cur.siba_notes || '').includes(note)) patch.siba_notes = cur.siba_notes ? `${cur.siba_notes} | ${line}` : line; }
        if (!Object.keys(patch).length) throw new Error('Nothing to change.');
        await patchBid(req, row, a.id, patch);
        return { ok: true, id: a.id, project: cur.project, changed: Object.keys(patch) };
      } },
    { name: 'rate_bid', title: 'Rate a bid on the Go / No-Go scorecard', description: 'Set Good / OK / Poor on scorecard questions (territory, size, sector, capacity, risk, odds), optionally with a one-line why. "clear" removes a rating. Returns the new score and suggestion.',
      inputSchema: obj({ id: { type: 'string' }, ratings: { type: 'object', description: 'e.g. {"territory":"good","risk":"ok"}', properties: Object.fromEntries(RATINGS.map((k) => [k, { type: 'string', enum: ['good', 'ok', 'poor', 'clear'] }])), additionalProperties: false },
        why: { type: 'object', description: 'Optional one-line reason per question, e.g. {"odds":"5 GCs pulled plans"}', properties: Object.fromEntries(RATINGS.map((k) => [k, { type: 'string' }])), additionalProperties: false } }, ['id']), annotations: RW,
      run: async (req, row, a) => {
        const cur = await getBid(req, row, a.id);
        const ratings = Object.assign({}, (cur.scorecard && cur.scorecard.ratings) || {});
        for (const [k, v] of Object.entries(a.ratings || {})) { if (!RATINGS.includes(k)) throw new Error(`Unknown question ${k}.`); if (v === 'clear') delete ratings[k]; else if (['good', 'ok', 'poor'].includes(v)) ratings[k] = v; else throw new Error(`${k}: use good, ok, poor or clear.`); }
        const notes = Object.assign({}, cur.score_notes || {});
        for (const [k, v] of Object.entries(a.why || {})) { if (!RATINGS.includes(k)) throw new Error(`Unknown question ${k}.`); const t = String(v || '').trim().slice(0, 200); if (t) notes[k] = t; else delete notes[k]; }
        await patchBid(req, row, a.id, { scorecard: Object.assign({}, cur.scorecard || {}, { ratings }), score_notes: notes });
        const cfg = (await appGet(req, row, '/estimating/config')).scorecard;
        return { ok: true, id: a.id, project: cur.project, ratings, ...scoreOf(cfg, ratings) };
      } },
    { name: 'decide_bid', title: 'Go / No-Go decision', description: 'Record the Go / No-Go call on a possible bid. Go puts it on the bid schedule (Not started). No-Go logs it as Passed and needs at least one reason from the list.',
      inputSchema: obj({ id: { type: 'string' }, decision: { type: 'string', enum: ['go', 'no_go'] },
        reasons: { type: 'array', items: { type: 'string', enum: ['Capacity', 'Territory', 'Size fit', 'Risk / terms (LDs, schedule)', "Low odds (crowded or another GC's owner)", 'Sub coverage'] }, description: 'No-Go reasons.' },
        note: { type: 'string', description: 'One line on why.' } }, ['id', 'decision']), annotations: RW,
      run: async (req, row, a) => {
        const cur = await getBid(req, row, a.id);
        const cfg = (await appGet(req, row, '/estimating/config')).scorecard;
        const sc = scoreOf(cfg, (cur.scorecard && cur.scorecard.ratings) || {});
        const who = await meName(req, row); const when = new Date().toISOString(); const note = String(a.note || '').trim().slice(0, 300);
        let patch;
        if (a.decision === 'go') patch = { status: 'Not started', decision: 'go', decision_score: sc.rated ? sc.score : null, decision_note: note, decided_by: who, decided_at: when };
        else if (a.decision === 'no_go') {
          const reasons = (Array.isArray(a.reasons) ? a.reasons : []).map(String);
          if (!reasons.length) throw new Error('Give at least one No-Go reason.');
          patch = { status: 'Passed', decision: 'no_go', decision_score: sc.rated ? sc.score : null, decision_note: note, decided_by: who, decided_at: when, nobid_reason: reasons[0], nobid_reasons: reasons, nobid_by: who };
        } else throw new Error('decision must be go or no_go.');
        await patchBid(req, row, a.id, patch);
        return { ok: true, id: a.id, project: cur.project, decision: a.decision, status: patch.status, score: sc.rated ? sc.score : null };
      } },
    { name: 'log_bid_results', title: 'Log bid results', description: 'Record bid-day results: every bidder and base amount (Fager-McGee must be one of them), any alternates (deducts as negative numbers, with which ones the owner accepted), and the outcome. Bidders are ranked on base plus accepted alternates. Replaces the bidder list on the bid.',
      inputSchema: obj({ id: { type: 'string' }, outcome: { type: 'string', enum: RESULT_OUT, description: 'Submitted = award pending.' },
        bidders: { type: 'array', items: { type: 'object', properties: { name: { type: 'string' }, amount: { type: 'number', description: 'Base bid, dollars' }, alternates: { type: 'array', items: { type: ['number', 'null'] }, description: 'Price per alternate, in the same order as alternates; null = not priced.' } }, required: ['name', 'amount'], additionalProperties: false } },
        alternates: { type: 'array', items: { type: 'object', properties: { no: { type: 'string' }, description: { type: 'string' }, accepted: { type: 'boolean' } }, additionalProperties: false } },
        loss_reason: { type: 'string', description: 'For Lost / No award, e.g. "Price – within 3%".' }, job_no: { type: 'string', description: 'Foundation job # when Won.' }, contract_amount: { type: 'number', description: 'Contract amount when Won.' } }, ['id', 'outcome', 'bidders']), annotations: RW,
      run: async (req, row, a) => {
        const cur = await getBid(req, row, a.id);
        if (!RESULT_OUT.includes(a.outcome)) throw new Error(`outcome must be one of: ${RESULT_OUT.join(', ')}.`);
        const alts = (Array.isArray(a.alternates) ? a.alternates : []).slice(0, 30).map((x, i) => ({ no: String(x.no || '').trim() || String(i + 1), desc: String(x.description || '').trim().slice(0, 120), accepted: !!x.accepted }));
        const acc = alts.map((x, i) => (x.accepted ? i : -1)).filter((i) => i >= 0);
        const rows = (Array.isArray(a.bidders) ? a.bidders : []).slice(0, 60).map((b) => ({ name: isUs(b.name) ? 'Fager-McGee' : String(b.name || '').trim().slice(0, 120), amount: money(b.amount) || 0,
          alts: alts.map((_, k) => { const v = Array.isArray(b.alternates) ? b.alternates[k] : null; return v == null ? null : money(v); }) })).filter((r) => r.name && r.amount > 0);
        const award = (r) => r.amount + acc.reduce((t, i) => t + (r.alts[i] || 0), 0);
        rows.sort((x, y) => award(x) - award(y));
        const usI = rows.findIndex((r) => isUs(r.name));
        if (usI < 0) throw new Error('Include Fager-McGee and our base bid in bidders.');
        const clean = rows.map((r) => Object.assign({ name: r.name, amount: r.amount }, alts.length ? { alts: r.alts } : {}));
        const won = a.outcome === 'Won'; const lostish = a.outcome === 'Lost' || a.outcome === 'No award';
        const patch = { status: a.outcome, res_bids: clean, alternates: alts, res_tab: '', res_our_bid: award(rows[usI]), res_low: award(rows[0]), res_low_bidder: rows[0].name, res_bidders: rows.length, res_rank: usI + 1,
          loss_reason: lostish ? String(a.loss_reason || '').slice(0, 120) : '', job_no: won ? String(a.job_no || cur.job_no || '').slice(0, 40) : (cur.job_no || ''),
          final_contract: won && a.contract_amount ? money(a.contract_amount) : (cur.final_contract || null), res_logged_at: new Date().toISOString() };
        await patchBid(req, row, a.id, patch);
        return { ok: true, id: a.id, project: cur.project, outcome: a.outcome, our_place: usI + 1, bidders: rows.length, our_total: patch.res_our_bid, low_total: patch.res_low, low_bidder: patch.res_low_bidder, ranked_on: acc.length ? `base + ${acc.map((i) => `Alt ${alts[i].no}`).join(', ')}` : 'base' };
      } },
    { name: 'request_time_off', title: 'Request my time off', description: 'Request time off for the signed-in person (past days are fine for missed time off). It goes to the usual approver. Use get_time_off or the app to see the answer.',
      inputSchema: obj({ start: { type: 'string', description: 'First day, YYYY-MM-DD' }, end: { type: 'string', description: 'Last day, YYYY-MM-DD (default: start)' }, type: { type: 'string', description: 'e.g. PTO, Vacation, Other (union crew: Vacation, Sick / medical, …)' },
        hours_per_day: { type: 'number', description: 'Default 8. Less than a full day is fine.' }, note: { type: 'string' }, weekdays_only: { type: 'boolean', description: 'Skip weekends and union holidays (default true).' } }, ['start', 'type']), annotations: RW,
      run: async (req, row, a) => {
        if (!isDate(a.start) || (a.end && !isDate(a.end))) throw new Error('Dates must be YYYY-MM-DD.');
        const r = await appCall(req, row, 'POST', '/time-off/request', { from: a.start, to: a.end || a.start, reason: a.type, hours: a.hours_per_day ?? undefined, note: String(a.note || '').slice(0, 300), weekdays_only: a.weekdays_only !== false });
        return { ok: true, requested_days: r.added, already_on_file: (r.skipped || []).length, message: 'Sent for approval.' };
      } },
    { name: 'enter_time_off', title: 'Enter time off for an employee', description: 'Enter approved time off for someone else, the same as Mark time off on the schedule (superintendents: field crew; Office Manager: office staff, PMs and superintendents; Workforce Manager: anyone).',
      inputSchema: obj({ employee: { type: 'string', description: 'Full name, or employee id from get_crew.' }, start: { type: 'string' }, end: { type: 'string' }, type: { type: 'string', description: 'e.g. Vacation, Sick / medical, Jury duty, PTO' },
        hours_per_day: { type: 'number' }, note: { type: 'string' }, weekdays_only: { type: 'boolean' } }, ['employee', 'start', 'type']), annotations: RW,
      run: async (req, row, a) => {
        if (!isDate(a.start) || (a.end && !isDate(a.end))) throw new Error('Dates must be YYYY-MM-DD.');
        const list = await appGet(req, row, '/employees');
        const key = String(a.employee || '').trim().toLowerCase();
        let hits = list.filter((e) => String(e.id) === key || nm(e).toLowerCase() === key);
        if (!hits.length) hits = list.filter((e) => nm(e).toLowerCase().includes(key));
        if (!hits.length) throw new Error(`No active employee matches "${a.employee}".`);
        if (hits.length > 1) throw new Error(`More than one match: ${hits.slice(0, 8).map((e) => `${nm(e)} (id ${e.id})`).join(', ')}. Use the id.`);
        const r = await appCall(req, row, 'POST', '/time-off', { employee_id: hits[0].id, from: a.start, to: a.end || a.start, reason: a.type, hours: a.hours_per_day ?? undefined, note: String(a.note || '').slice(0, 150), weekdays_only: a.weekdays_only !== false });
        return { ok: true, employee: nm(hits[0]), days_added: r.added, conflicts: r.conflicts || [] };
      } },
  ];
  const READ_TOOLS = TOOLS;
  const toolsFor = (row) => (canWrite(row.scope) ? READ_TOOLS.concat(WRITE_TOOLS) : READ_TOOLS);
  const byName = new Map(READ_TOOLS.concat(WRITE_TOOLS).map((t) => [t.name, t]));

  async function handle(req, row, msg) {
    const reply = (result) => ({ jsonrpc: '2.0', id: msg.id, result });
    const fail = (code, message) => ({ jsonrpc: '2.0', id: msg && msg.id !== undefined ? msg.id : null, error: { code, message } });
    if (!msg || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') return fail(-32600, 'Invalid request');
    if (msg.id === undefined) return null; // notification
    const p = msg.params || {};
    switch (msg.method) {
      case 'initialize':
        return reply({
          protocolVersion: MCP_VERSIONS.includes(p.protocolVersion) ? p.protocolVersion : MCP_VERSIONS[1],
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: 'fm-workforce', title: 'FM Workforce', version: '2.0.0' },
          instructions: `Fager-McGee Workforce app, signed in as ${row.user_name}. Reads: crew schedule, projects, crew list, time off, bid board (open bids, Go / No-Go leads, results) and verified hours. ${canWrite(row.scope) ? 'Changes (this connection allows them): add and update bids, Go / No-Go ratings and decisions, bid results with alternates, and time off. Confirm with the person before each change; nothing can be deleted.' : 'This connection is read-only.'} Everything follows this login's permissions. Dates are YYYY-MM-DD, Central time.`,
        });
      case 'ping': return reply({});
      case 'tools/list': return reply({ tools: toolsFor(row).map(({ run, ...t }) => t) });
      case 'tools/call': {
        const t = byName.get(p.name);
        if (!t) return fail(-32602, `Unknown tool: ${p.name}`);
        if (!toolsFor(row).includes(t)) return reply({ content: [{ type: 'text', text: 'This connection is read-only. To make changes, disconnect FM Workforce in Claude, connect again and pick "Read and make changes".' }], isError: true });
        try {
          const data = await t.run(req, row, p.arguments || {});
          const wrapped = Array.isArray(data) ? { items: data, count: data.length } : data;
          return reply({ content: [{ type: 'text', text: JSON.stringify(wrapped) }], structuredContent: wrapped });
        } catch (e) {
          return reply({ content: [{ type: 'text', text: e.message || 'Something went wrong.' }], isError: true });
        }
      }
      default: return fail(-32601, `Method not found: ${msg.method}`);
    }
  }

  app.options('/mcp', (_q, res) => { cors(res); res.status(204).end(); });
  app.all('/mcp', async (req, res) => {
    const row = tokenRow(req);
    if (!row) return challenge(req, res, 'Sign in to FM Workforce.');
    cors(res);
    if (req.method !== 'POST') { res.set('Allow', 'POST'); return res.status(405).json({ error: 'Use POST.' }); }
    db.prepare("UPDATE oauth_tokens SET last_used_at = datetime('now') WHERE id = ?").run(row.id);
    const body = req.body;
    if (Array.isArray(body)) {
      const out = (await Promise.all(body.map((m) => handle(req, row, m)))).filter(Boolean);
      return out.length ? res.json(out) : res.status(202).end();
    }
    const out = await handle(req, row, body);
    return out ? res.json(out) : res.status(202).end();
  });
}

module.exports = { mountConnector, redirectAllowed, VIA_SECRET };
