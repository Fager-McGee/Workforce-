'use strict';
// Signed-in Claude connector: OAuth (register → sign in → allow → code → token, PKCE) and read-only MCP tools
// that run with the signed-in login's own permissions.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const db = require('../server/db');
const auth = require('../server/auth');
const { createApp } = require('../server/app');
const { redirectAllowed } = require('../server/connector');

const conn = db.open(':memory:');
let server; let root;
const CB = 'https://claude.ai/api/mcp/auth_callback';

before(async () => {
  const ins = conn.prepare('INSERT INTO users (username, name, password_hash, role) VALUES (?, ?, ?, ?)');
  ins.run('boss', 'Boss Manager', auth.hashPassword('password1'), 'admin');
  ins.run('field', 'Field Hand', auth.hashPassword('password1'), 'viewer');
  conn.prepare("INSERT INTO projects (job_number, name, status) VALUES ('26-001', 'Demo Library', 'active')").run();
  server = createApp(conn).listen(0);
  await new Promise((r) => server.once('listening', r));
  root = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

const form = (o) => new URLSearchParams(o).toString();
const post = (path, body, headers = {}) => fetch(root + path, { method: 'POST', redirect: 'manual', headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...headers }, body: form(body) });
const pkce = () => { const v = crypto.randomBytes(32).toString('base64url'); return { v, c: crypto.createHash('sha256').update(v).digest('base64url') }; };

async function register() {
  const r = await fetch(`${root}/oauth/register`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ client_name: 'Claude', redirect_uris: [CB] }) });
  assert.equal(r.status, 201);
  return (await r.json()).client_id;
}
// Sign in on the authorize page and allow; returns the code.
async function signIn(clientId, username, challenge, access = 'read') {
  const q = new URLSearchParams({ response_type: 'code', client_id: clientId, redirect_uri: CB, code_challenge: challenge, code_challenge_method: 'S256', state: 'xyz', scope: 'workforce' });
  const page = await (await fetch(`${root}/oauth/authorize?${q}`)).text();
  assert.match(page, /Sign in to connect Claude/);
  const reqId = /name="req" value="([^"]+)"/.exec(page)[1];
  const bad = await post('/oauth/authorize', { req: reqId, action: 'login', username, password: 'nope' });
  assert.equal(bad.status, 401);
  const login = await post('/oauth/authorize', { req: reqId, action: 'login', username, password: 'password1' });
  const cookie = login.headers.get('set-cookie').split(';')[0];
  assert.match(await login.text(), /Allow Claude to use FM Workforce\?/);
  const allow = await post('/oauth/authorize', { req: reqId, action: 'allow', access }, { cookie });
  assert.equal(allow.status, 302);
  const loc = new URL(allow.headers.get('location'));
  assert.equal(`${loc.origin}${loc.pathname}`, CB);
  assert.equal(loc.searchParams.get('state'), 'xyz');
  return loc.searchParams.get('code');
}
async function tokens(clientId, code, verifier) {
  return post('/oauth/token', { grant_type: 'authorization_code', client_id: clientId, code, redirect_uri: CB, code_verifier: verifier });
}
const mcp = async (token, method, params) => {
  const r = await fetch(`${root}/mcp`, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
  return { status: r.status, body: r.status === 200 ? await r.json() : null, headers: r.headers };
};
const call = async (token, name, args = {}) => (await mcp(token, 'tools/call', { name, arguments: args })).body.result;

test('discovery: /mcp asks for sign-in; metadata is under path forms; root probes stay 404 for the token connector', async () => {
  const r = await fetch(`${root}/mcp`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
  assert.equal(r.status, 401);
  assert.match(r.headers.get('www-authenticate'), /resource_metadata="http:\/\/127\.0\.0\.1:\d+\/\.well-known\/oauth-protected-resource\/mcp"/);
  const prm = await (await fetch(`${root}/.well-known/oauth-protected-resource/mcp`)).json();
  assert.equal(prm.resource, `${root}/mcp`);
  const asm = await (await fetch(`${root}/.well-known/oauth-authorization-server/oauth`)).json();
  assert.equal(asm.issuer, `${root}/oauth`);
  assert.deepEqual(asm.code_challenge_methods_supported, ['S256']);
  for (const p of ['/.well-known/oauth-protected-resource', '/.well-known/oauth-authorization-server']) assert.equal((await fetch(root + p)).status, 404, p);
});

test('only Claude callbacks can register', async () => {
  assert.ok(redirectAllowed('https://claude.ai/api/mcp/auth_callback'));
  assert.ok(redirectAllowed('https://claude.com/api/mcp/auth_callback'));
  assert.ok(redirectAllowed('http://localhost:33418/callback'));
  assert.ok(!redirectAllowed('https://evil.example.com/cb'));
  assert.ok(!redirectAllowed('http://claude.ai/cb'));
  const r = await fetch(`${root}/oauth/register`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ redirect_uris: ['https://evil.example.com/cb'] }) });
  assert.equal(r.status, 400);
});

test('sign in, allow, PKCE token, read tools as that login; refresh rotates', async () => {
  const clientId = await register();
  const { v, c } = pkce();
  const code = await signIn(clientId, 'boss', c);
  // Wrong verifier fails and burns the code
  assert.equal((await tokens(clientId, code, 'wrong-verifier')).status, 400);
  assert.equal((await tokens(clientId, code, v)).status, 400);
  const p2 = pkce();
  const code2 = await signIn(clientId, 'boss', p2.c);
  const tr = await tokens(clientId, code2, p2.v);
  assert.equal(tr.status, 200);
  const tok = await tr.json();
  assert.equal(tok.token_type, 'Bearer'); assert.ok(tok.refresh_token);

  const init = await mcp(tok.access_token, 'initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
  assert.match(init.body.result.instructions, /Boss Manager/);
  const names = (await mcp(tok.access_token, 'tools/list')).body.result.tools.map((t) => t.name);
  assert.deepEqual(names.sort(), ['get_bid', 'get_bids', 'get_crew', 'get_hours', 'get_projects', 'get_schedule', 'get_time_off', 'whoami']);
  assert.ok((await mcp(tok.access_token, 'tools/list')).body.result.tools.every((t) => t.annotations.readOnlyHint));

  const me = await call(tok.access_token, 'whoami');
  assert.equal(me.structuredContent.username, 'boss'); assert.equal(me.structuredContent.permissions.admin, 3);
  const projects = await call(tok.access_token, 'get_projects');
  assert.equal(projects.structuredContent.items[0].job, '26-001');
  const sched = await call(tok.access_token, 'get_schedule', { week_of: '2026-12-09' });
  assert.equal(sched.structuredContent.week.start, '2026-12-07');
  assert.ok(!sched.isError);

  // Refresh: new tokens work, the old refresh and access tokens don't
  const rr = await post('/oauth/token', { grant_type: 'refresh_token', client_id: clientId, refresh_token: tok.refresh_token });
  assert.equal(rr.status, 200);
  const tok2 = await rr.json();
  assert.equal((await post('/oauth/token', { grant_type: 'refresh_token', client_id: clientId, refresh_token: tok.refresh_token })).status, 400);
  assert.equal((await mcp(tok.access_token, 'tools/list')).status, 401);
  assert.equal((await mcp(tok2.access_token, 'tools/list')).status, 200);

  // Turning the login off cuts Claude off too
  conn.prepare("UPDATE users SET active = 0 WHERE username = 'boss'").run();
  assert.equal((await mcp(tok2.access_token, 'tools/list')).status, 401);
  conn.prepare("UPDATE users SET active = 1 WHERE username = 'boss'").run();
});

test('a field login only reads what it can see in the app', async () => {
  const clientId = await register();
  const { v, c } = pkce();
  const tok = await (await tokens(clientId, await signIn(clientId, 'field', c), v)).json();
  const bids = await call(tok.access_token, 'get_bids');
  assert.equal(bids.isError, true); // no Estimating access
  const hours = await call(tok.access_token, 'get_hours');
  assert.equal(hours.isError, true); // no Verify Hours access
  const sched = await call(tok.access_token, 'get_schedule');
  assert.ok(!sched.isError); // field logins can view the schedule
});

test('read-and-write connection: bids, Go / No-Go, results with alternates, time off; all marked via Claude', async () => {
  conn.prepare("INSERT INTO employees (first_name, last_name, trade, employee_type) VALUES ('Demo', 'Carpenter', 'Carpenter', 'union')").run();
  const clientId = await register();
  const { v, c } = pkce();
  const tok = await (await tokens(clientId, await signIn(clientId, 'boss', c, 'write'), v)).json();
  assert.match(tok.scope, /workforce:write/);
  const names = (await mcp(tok.access_token, 'tools/list')).body.result.tools.map((t) => t.name);
  for (const n of ['add_possible_bid', 'update_bid', 'rate_bid', 'decide_bid', 'log_bid_results', 'request_time_off', 'enter_time_off']) assert.ok(names.includes(n), n);

  const add = await call(tok.access_token, 'add_possible_bid', { project: 'Demo Fire Station', owner: 'City of Demo', bid_date: '2027-01-20', rom: 1250000, sector: 'Public – Municipal/County', source: 'SIBA / plan room' });
  assert.ok(!add.isError, JSON.stringify(add));
  const id = add.structuredContent.id;
  const leads = (await call(tok.access_token, 'get_bids', { view: 'leads' })).structuredContent.items;
  assert.equal(leads.find((b) => b.id === id).rom, 1250000);

  const bad = await call(tok.access_token, 'update_bid', { id, sector: 'Mars' });
  assert.equal(bad.isError, true);
  const up = await call(tok.access_token, 'update_bid', { id, architect: 'Demo Architects (Marion)', estimators: ['Pat Estimator'] });
  assert.deepEqual(up.structuredContent.changed.sort(), ['architect', 'estimator', 'team']);

  const rate = await call(tok.access_token, 'rate_bid', { id, ratings: { territory: 'good', size: 'good', sector: 'good', capacity: 'good', risk: 'ok', odds: 'good' }, why: { risk: 'LDs $500/day' } });
  assert.equal(rate.structuredContent.rated, 6); assert.ok(rate.structuredContent.score > 75);
  assert.equal((await call(tok.access_token, 'decide_bid', { id, decision: 'no_go' })).isError, true); // needs a reason
  const go = await call(tok.access_token, 'decide_bid', { id, decision: 'go', note: 'Good owner, open week' });
  assert.equal(go.structuredContent.status, 'Not started');

  assert.equal((await call(tok.access_token, 'log_bid_results', { id, outcome: 'Lost', bidders: [{ name: 'Demo Builders', amount: 1 }] })).isError, true); // FM missing
  const res = await call(tok.access_token, 'log_bid_results', { id, outcome: 'Won', job_no: '27-010', contract_amount: 1353000,
    alternates: [{ no: '1', description: 'Turf', accepted: true }, { no: '2', description: 'Delete canopy', accepted: true }],
    bidders: [{ name: 'Demo Builders', amount: 1195000, alternates: [210000, -30000] }, { name: 'FM', amount: 1210000, alternates: [185000, -42000] }] });
  assert.ok(!res.isError, JSON.stringify(res));
  assert.equal(res.structuredContent.our_place, 1); assert.equal(res.structuredContent.our_total, 1353000);
  const full = (await call(tok.access_token, 'get_bid', { id })).structuredContent;
  assert.equal(full.status, 'Won'); assert.equal(full.res_bids[0].name, 'Fager-McGee'); assert.equal(full.alternates.length, 2); assert.equal(full.decided_by, 'Boss Manager');

  const emp = conn.prepare("SELECT id FROM employees WHERE last_name = 'Carpenter'").get().id;
  const off = await call(tok.access_token, 'enter_time_off', { employee: 'demo carpenter', start: '2027-02-01', end: '2027-02-03', type: 'Vacation' });
  assert.ok(!off.isError, JSON.stringify(off)); assert.equal(off.structuredContent.days_added, 3);
  assert.equal(conn.prepare("SELECT COUNT(*) AS n FROM time_off WHERE employee_id = ?").get(emp).n, 3);

  // Audit entries from Claude are marked; a request from outside can't fake the mark
  const marked = conn.prepare("SELECT details FROM audit_log WHERE details LIKE '%\"via\":\"claude\"%'").all();
  assert.ok(marked.length >= 3, `marked ${marked.length}`);
});

test('read-only connection hides and refuses write tools', async () => {
  const clientId = await register();
  const { v, c } = pkce();
  const tok = await (await tokens(clientId, await signIn(clientId, 'boss', c, 'read'), v)).json();
  assert.equal(tok.scope, 'workforce');
  const names = (await mcp(tok.access_token, 'tools/list')).body.result.tools.map((t) => t.name);
  assert.ok(!names.includes('add_possible_bid'));
  const r = await call(tok.access_token, 'add_possible_bid', { project: 'Should Not Save' });
  assert.equal(r.isError, true); assert.match(r.content[0].text, /read-only/);
});

test('a field login with a write connection still cannot change bids', async () => {
  const clientId = await register();
  const { v, c } = pkce();
  const tok = await (await tokens(clientId, await signIn(clientId, 'field', c, 'write'), v)).json();
  const r = await call(tok.access_token, 'add_possible_bid', { project: 'Field Try' });
  assert.equal(r.isError, true);
});

test('nightly bid scan: leads carry their SIBA / CDB reference, can only be added once, and take dated notes', async () => {
  const clientId = await register();
  const { v, c } = pkce();
  const tok = await (await tokens(clientId, await signIn(clientId, 'boss', c, 'write'), v)).json();
  const a = await call(tok.access_token, 'add_possible_bid', { project: 'Demo Public Safety Building', siba_job: '2026-0982', county: 'Jackson', planholders: 'GC: Demo Builders', flags: 'In territory', source: 'SIBA / plan room' });
  assert.ok(!a.isError, JSON.stringify(a));
  assert.equal(a.structuredContent.id, 'SIBA-2026-0982');
  const again = await call(tok.access_token, 'add_possible_bid', { project: 'Demo Public Safety Building', siba_job: '2026-0982' });
  assert.equal(again.isError, true); assert.match(again.content[0].text, /Already on the board as SIBA-2026-0982/);
  const cdb = await call(tok.access_token, 'add_possible_bid', { project: 'Demo CDB Roof', cdb_project: '810-006-007', source: 'CDB solicitation' });
  assert.equal(cdb.structuredContent.id, 'CDB-810-006-007');
  const found = (await call(tok.access_token, 'get_bids', { view: 'leads', search: '2026-0982' })).structuredContent.items;
  assert.equal(found.length, 1); assert.equal(found[0].siba_job, '2026-0982');
  const up = await call(tok.access_token, 'update_bid', { id: 'SIBA-2026-0982', add_note: 'Addendum 1: bid date moved to 1/20', bid_date: '2027-01-20', planholders: 'GC: Demo Builders; Other GC' });
  assert.ok(!up.isError, JSON.stringify(up));
  const full = (await call(tok.access_token, 'get_bid', { id: 'SIBA-2026-0982' })).structuredContent;
  assert.match(full.siba_notes, /Addendum 1/); assert.equal(full.bid_date, '2027-01-20'); assert.equal(full.county, 'Jackson'); assert.equal(full.siba_flags, 'In territory');
});
