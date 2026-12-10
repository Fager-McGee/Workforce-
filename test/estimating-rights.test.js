'use strict';
// Bid board safety: each Estimating page's edit right guards its own part of a bid, logins never set
// up can only view, dollar changes are logged, deleted bids can be put back, and the daily backup.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const zlib = require('node:zlib');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const db = require('../server/db');
const auth = require('../server/auth');
const perms = require('../server/perms');
const backup = require('../server/backup');
const { createApp } = require('../server/app');

const conn = db.open(':memory:');
const sent = [];
const notifier = { configured: true, method: 'SMTP', from: 'workforce@example.com', send: async (m) => { sent.push(m); return { sent: true }; } };
const backupEnv = { BACKUP_EMAIL_TO: 'backups@example.com' };
let server; let base;

const grid = (over) => JSON.stringify({ ...perms.TEMPLATES.estimator.perm, ...over });
before(async () => {
  const add = conn.prepare('INSERT INTO users (username, name, password_hash, role, permissions) VALUES (?, ?, ?, ?, ?)');
  const pw = auth.hashPassword('password1');
  add.run('boss', 'Boss', pw, 'admin', null);
  add.run('est', 'Estimator', pw, 'office', grid({}));
  add.run('sched', 'Schedule Only', pw, 'office', grid({ est_gng: 1, est_history: 1 }));
  add.run('gng', 'Go No-Go Only', pw, 'office', grid({ est_schedule: 1, est_history: 1 }));
  add.run('hist', 'Results Only', pw, 'office', grid({ est_schedule: 1, est_gng: 1 }));
  add.run('acct', 'Accounting', pw, 'office', null); // never set up
  add.run('om', 'Office Manager', pw, 'office_admin', null); // never set up
  server = createApp(conn, { notifier, backupEnv }).listen(0);
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}/api`;
});
after(() => server.close());

async function login(username) {
  const r = await fetch(`${base}/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username, password: 'password1' }) });
  assert.equal(r.status, 200);
  const cookie = r.headers.get('set-cookie').split(';')[0];
  return async (method, p, body) => {
    const res = await fetch(base + p, { method, headers: { cookie, ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}) }, body: body !== undefined ? JSON.stringify(body) : undefined });
    const text = await res.text();
    let json; try { json = JSON.parse(text); } catch { json = text; }
    return { status: res.status, body: json };
  };
}
const bid = (id, extra) => ({ project: `Project ${id}`, status: 'In progress', bid_date: '2027-01-15', team: [], rom: 1000000, ...extra });

test('logins never set up can view Estimating but not change it; admins keep full access', async () => {
  assert.deepEqual([perms.legacy({ role: 'office' }).est_history, perms.legacy({ role: 'office_admin' }).est_gng, perms.legacy({ role: 'office', can_view_payroll: 1 }).est_schedule], [1, 1, 1]);
  assert.equal(perms.legacy({ role: 'admin' }).est_history, 2);
  const est = await login('est');
  assert.equal((await est('PUT', '/estimating/store/bids/V1', bid('V1'))).status, 200);
  for (const u of ['acct', 'om']) {
    const c = await login(u);
    assert.equal((await c('GET', '/estimating/store/bids')).status, 200);
    assert.equal((await c('PATCH', '/estimating/store/bids/V1', { res_our_bid: 1 })).status, 403);
    assert.equal((await c('PATCH', '/estimating/store/bids/V1', { notes: 'x' })).status, 403);
    assert.equal((await c('DELETE', '/estimating/store/bids/V1')).status, 403);
  }
  const boss = await login('boss');
  assert.equal((await boss('PATCH', '/estimating/store/bids/V1', { status: 'Won', res_our_bid: 990000 })).status, 200);
});

test('results need edit on Bid Results & History', async () => {
  const sched = await login('sched'); const hist = await login('hist');
  assert.equal((await sched('PUT', '/estimating/store/bids/R1', bid('R1'))).status, 200);
  // Schedule fields are fine; results and award statuses are not.
  assert.equal((await sched('PATCH', '/estimating/store/bids/R1', { bid_date: '2027-01-20', status: 'Submitted' })).status, 200);
  const r = await sched('PATCH', '/estimating/store/bids/R1', { res_our_bid: 1200000 });
  assert.equal(r.status, 403); assert.match(r.body.error, /Bid Results & History/); assert.deepEqual(r.body.pages, ['Bid Results & History']);
  assert.equal((await sched('PATCH', '/estimating/store/bids/R1', { status: 'Won' })).status, 403);
  // Sending a result field unchanged (the board often re-sends values) is not a change.
  assert.equal((await sched('PATCH', '/estimating/store/bids/R1', { res_our_bid: null, notes: 'Addendum 2 out' })).status, 200);
  // A whole-document save can't slip results in either.
  const cur = (await sched('GET', '/estimating/store/bids/R1')).body.data;
  assert.equal((await sched('PUT', '/estimating/store/bids/R1', { ...cur, res_low: 1100000 })).status, 403);
  // The results editor logs them.
  assert.equal((await hist('PATCH', '/estimating/store/bids/R1', { status: 'Lost', res_our_bid: 1200000, res_low: 1150000, res_bids: [{ name: 'Samron', amount: 1150000 }, { name: 'Fager-McGee', amount: 1200000 }] })).status, 200);
  // ...but can't move the bid date (Schedule) or rate it (Go / No-Go).
  assert.equal((await hist('PATCH', '/estimating/store/bids/R1', { bid_date: '2027-02-01' })).status, 403);
  assert.equal((await hist('PATCH', '/estimating/store/bids/R1', { scorecard: { ratings: { risk: 'good' } } })).status, 403);
  // Deleting a bid with results needs results rights as well.
  assert.equal((await sched('DELETE', '/estimating/store/bids/R1')).status, 403);
  assert.equal((await sched('GET', '/estimating/store/bids/R1')).body.data.res_low, 1150000);
});

test('decisions need edit on Go / No-Go', async () => {
  const gng = await login('gng'); const sched = await login('sched');
  assert.equal((await gng('PUT', '/estimating/store/bids/G1', { project: 'Lead One', status: 'Lead', scorecard: { ratings: { territory: 'good' } } })).status, 200);
  assert.equal((await sched('PATCH', '/estimating/store/bids/G1', { status: 'Not started', decision: 'go' })).status, 403);
  assert.equal((await gng('PATCH', '/estimating/store/bids/G1', { status: 'Not started', decision: 'go', decided_by: 'Go No-Go Only' })).status, 200);
  assert.equal((await gng('PATCH', '/estimating/store/bids/G1', { res_our_bid: 5 })).status, 403);
  // Competitor names: Go / No-Go or Results. Pre-bid events: Schedule.
  assert.equal((await gng('PUT', '/estimating/store/config/competitors', { names: ['Samron'] })).status, 200);
  assert.equal((await gng('POST', '/estimating/store/deadlines', { bid_id: 'G1', date: '2027-01-02' })).status, 403);
  assert.equal((await sched('POST', '/estimating/store/deadlines', { bid_id: 'G1', date: '2027-01-02' })).status, 200);
});

test('every change to a dollar amount is logged with old and new value and who made it', async () => {
  const est = await login('est');
  assert.equal((await est('PUT', '/estimating/store/bids/M1', bid('M1', { rom: 2000000 }))).status, 200);
  assert.equal((await est('PATCH', '/estimating/store/bids/M1', { rom: 2250000, notes: 'bigger' })).status, 200);
  assert.equal((await est('PATCH', '/estimating/store/bids/M1', { notes: 'no money here' })).status, 200);
  assert.equal((await est('PATCH', '/estimating/store/bids/M1', { status: 'Won', res_our_bid: 2210000, final_contract: 2205000 })).status, 200);
  const rows = conn.prepare(`SELECT l.details, u.username, l.at FROM audit_log l JOIN users u ON u.id = l.user_id WHERE l.action = 'amounts' ORDER BY l.id`).all()
    .map((r) => ({ ...r, d: JSON.parse(r.details) })).filter((r) => r.d.id === 'M1');
  assert.equal(rows.length, 3);
  assert.deepEqual(rows[0].d.changes.rom, { from: null, to: 2000000 });
  assert.deepEqual(rows[1].d.changes, { rom: { from: 2000000, to: 2250000 } });
  assert.deepEqual(rows[2].d.changes, { res_our_bid: { from: null, to: 2210000 }, final_contract: { from: null, to: 2205000 } });
  assert.ok(rows.every((r) => r.username === 'est' && r.at && r.d.project === 'Project M1'));
});

test('a deleted bid can be put back by an admin, with its pre-bid events', async () => {
  const est = await login('est'); const boss = await login('boss');
  assert.equal((await est('PUT', '/estimating/store/bids/D1', bid('D1', { status: 'Lost', res_our_bid: 800000 }))).status, 200);
  const ev = (await est('POST', '/estimating/store/deadlines', { bid_id: 'D1', kind: 'Pre-bid', date: '2027-01-05' })).body.id;
  assert.equal((await est('DELETE', '/estimating/store/bids/D1')).status, 200);
  assert.equal((await est('DELETE', `/estimating/store/deadlines/${ev}`)).status, 200);
  assert.equal((await est('GET', '/estimating/store/bids/D1')).body.data, null);
  assert.equal((await est('GET', '/estimating/trash')).status, 403); // admins only
  const list = (await boss('GET', '/estimating/trash')).body;
  const row = list.find((r) => r.id === 'D1');
  assert.equal(row.project, 'Project D1'); assert.equal(row.our_bid, 800000); assert.equal(row.deleted_by, 'Estimator'); assert.equal(row.on_board, false);
  assert.ok(!list.some((r) => r.id === ev)); // events don't clutter the list
  const r = await boss('POST', `/estimating/trash/${row.seq}/restore`);
  assert.equal(r.status, 200); assert.equal(r.body.events, 1);
  assert.equal((await est('GET', '/estimating/store/bids/D1')).body.data.res_our_bid, 800000);
  assert.equal((await est('GET', `/estimating/store/deadlines/${ev}`)).body.data.bid_id, 'D1');
  assert.equal((await boss('POST', `/estimating/trash/${row.seq}/restore`)).status, 409);
  assert.equal((await boss('GET', '/estimating/trash')).body.find((x) => x.seq === row.seq).on_board, true);
});

test("the board's own Undo after a delete marks the copy as back on the board", async () => {
  const est = await login('est'); const boss = await login('boss');
  const doc = bid('U1');
  await est('PUT', '/estimating/store/bids/U1', doc);
  await est('DELETE', '/estimating/store/bids/U1');
  await est('PUT', '/estimating/store/bids/U1', doc);
  const row = (await boss('GET', '/estimating/trash')).body.find((x) => x.id === 'U1');
  assert.equal(row.on_board, true); assert.equal(row.restored_by, 'Estimator');
});

test('daily backup: a compressed copy without sign-in sessions, emailed as an attachment', async () => {
  sent.length = 0;
  const boss = await login('boss');
  const before = (await boss('GET', '/backup/status')).body;
  assert.equal(before.enabled, true); assert.deepEqual(before.to, ['backups@example.com']);
  const r = await boss('POST', '/backup/run');
  assert.equal(r.status, 200); assert.ok(r.body.last_ok); assert.equal(r.body.last_error, null);
  assert.equal(sent.length, 1); assert.equal(sent[0].to, 'backups@example.com');
  const att = sent[0].attachments[0];
  assert.match(att.filename, /^workforce-backup-\d{4}-\d{2}-\d{2}\.db\.gz$/);
  const file = path.join(os.tmpdir(), `wf-test-restore-${Date.now()}.db`);
  fs.writeFileSync(file, zlib.gunzipSync(att.content));
  const copy = new DatabaseSync(file);
  try {
    assert.equal(copy.prepare('SELECT COUNT(*) AS n FROM sessions').get().n, 0);
    assert.ok(copy.prepare('SELECT COUNT(*) AS n FROM users').get().n >= 7);
    assert.ok(copy.prepare("SELECT COUNT(*) AS n FROM est_docs WHERE coll = 'bids'").get().n > 0);
  } finally { copy.close(); fs.rmSync(file, { force: true }); }
  // The live database still has everyone signed in.
  assert.ok(conn.prepare('SELECT COUNT(*) AS n FROM sessions').get().n > 0);
  const est = await login('est');
  assert.equal((await est('POST', '/backup/run')).status, 403);
});

test('backup stays off until an address is set, and says why it can not send', async () => {
  await assert.rejects(backup.runBackup(conn, notifier, {}), /BACKUP_EMAIL_TO/);
  await assert.rejects(backup.runBackup(conn, { configured: false }, backupEnv), /Email is not set up/);
  assert.match(backup.backupStatus(conn, notifier, backupEnv).last_error, /Email is not set up/);
  assert.equal(backup.startBackupSchedule(conn, notifier, {}, { log() {}, error() {} }), null);
  assert.equal(backup.settingsOf({ BACKUP_EMAIL_TO: 'a@x.com, b@x.com', BACKUP_HOUR_UTC: '30' }).hour, 8);
  assert.deepEqual(backup.settingsOf({ BACKUP_EMAIL_TO: 'a@x.com, b@x.com' }).to, ['a@x.com', 'b@x.com']);
});

test('Microsoft 365 email carries the backup as a file attachment', async () => {
  const { createNotifier } = require('../server/notify');
  let body = null;
  const fake = async (url, init) => {
    if (url.includes('/token')) return { ok: true, json: async () => ({ access_token: 't', expires_in: 3600 }) };
    body = JSON.parse(init.body); return { ok: true, status: 202, json: async () => ({}) };
  };
  const n = createNotifier({ MS_TENANT_ID: 't', MS_CLIENT_ID: 'c', MS_CLIENT_SECRET: 's', MAIL_FROM: 'workforce@example.com' }, fake);
  await n.send({ to: 'a@example.com', subject: 's', text: 'x', attachments: [{ filename: 'b.db.gz', content: Buffer.from('hello'), contentType: 'application/gzip' }] });
  assert.deepEqual(body.message.attachments, [{ '@odata.type': '#microsoft.graph.fileAttachment', name: 'b.db.gz', contentType: 'application/gzip', contentBytes: Buffer.from('hello').toString('base64') }]);
});

test('bid-day pricing fields are optional and guarded like results', async () => {
  const sched = await login('sched'); const hist = await login('hist'); const boss = await login('boss');
  // A bid saved the old way (no bid-day fields) still saves and reads back unchanged.
  assert.equal((await sched('PUT', '/estimating/store/bids/BD1', bid('BD1'))).status, 200);
  assert.equal((await hist('PATCH', '/estimating/store/bids/BD1', { status: 'Lost', res_our_bid: 1200000, res_low: 1100000 })).status, 200);
  const old = (await hist('GET', '/estimating/store/bids/BD1')).body.data;
  assert.equal(old.ohp_pct, undefined); assert.equal(old.res_low, 1100000);
  // Results rights can log OH&P, supervision against the job length, and sub coverage.
  const day = { ohp_pct: 8.5, gc_months: 10, proj_months: 12, sub_bids: 34, leveling: 'Yes', sub_note: '1 roofer' };
  assert.equal((await hist('PATCH', '/estimating/store/bids/BD1', day)).status, 200);
  const got = (await hist('GET', '/estimating/store/bids/BD1')).body.data;
  for (const [k, v] of Object.entries(day)) assert.equal(got[k], v);
  // Schedule-only rights can't change them, but re-sending them blank on an older bid is not a change.
  const r = await sched('PATCH', '/estimating/store/bids/BD1', { ohp_pct: 12 });
  assert.equal(r.status, 403); assert.deepEqual(r.body.pages, ['Bid Results & History']);
  assert.equal((await sched('PUT', '/estimating/store/bids/BD2', bid('BD2'))).status, 200);
  assert.equal((await sched('PATCH', '/estimating/store/bids/BD2', { ohp_pct: null, sub_note: '', notes: 'x' })).status, 200);
  // The history import carries them straight into the bid.
  const imp = await boss('POST', '/estimating/import', { docs: [{ coll: 'bids', id: 'hist-BD3', data: { project: 'Imported', status: 'Won', bid_date: '2025-05-01', res_our_bid: 900000, ohp_pct: 10, gc_months: 6 } }] });
  assert.equal(imp.status, 200);
  const d3 = (await boss('GET', '/estimating/store/bids/hist-BD3')).body.data;
  assert.equal(d3.ohp_pct, 10); assert.equal(d3.gc_months, 6);
});
