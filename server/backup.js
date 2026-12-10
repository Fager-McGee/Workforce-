'use strict';
// Automatic daily backup off the Render disk.
//
// Once a day the app takes a consistent copy of the database, removes the sign-in sessions from the
// copy (so a lost backup can't be used to sign in), compresses it and emails it as an attachment
// through the app's existing email setup (Microsoft 365 or SMTP; see notify.js). No new service.
//
// Off until BACKUP_EMAIL_TO is set (one address, or several separated by commas). Optional:
//   BACKUP_HOUR_UTC  hour of the day (UTC, 0-23) to send it; default 8 = 2 AM Central standard time.
// The last result shows on Admin > Settings, where an admin can also send one right away.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');
const { DatabaseSync } = require('node:sqlite');

// Microsoft 365 takes at most 4 MB per message through Graph's sendMail, and attachments grow by a
// third when encoded, so a compressed copy over about 2.9 MB can't go by Microsoft 365 email.
const GRAPH_MAX = 2.9 * 1024 * 1024;
const SMTP_MAX = 20 * 1024 * 1024;

function settingsOf(env) {
  const to = String(env.BACKUP_EMAIL_TO || '').split(',').map((s) => s.trim()).filter(Boolean);
  const hour = Number.isInteger(Number(env.BACKUP_HOUR_UTC)) && Number(env.BACKUP_HOUR_UTC) >= 0 && Number(env.BACKUP_HOUR_UTC) <= 23 ? Number(env.BACKUP_HOUR_UTC) : 8;
  return { to, hour, enabled: to.length > 0 };
}

// A compressed copy of the database without sign-in sessions. Returns { name, data, bytes, dbBytes }.
function snapshot(db) {
  const file = path.join(os.tmpdir(), `wf-auto-backup-${process.pid}-${Date.now()}.db`);
  try {
    db.prepare('VACUUM INTO ?').run(file);
    const copy = new DatabaseSync(file);
    try { copy.exec('DELETE FROM sessions; VACUUM;'); } finally { copy.close(); }
    const raw = fs.readFileSync(file);
    const data = zlib.gzipSync(raw, { level: 9 });
    const stamp = new Date().toISOString().slice(0, 10);
    return { name: `workforce-backup-${stamp}.db.gz`, data, bytes: data.length, dbBytes: raw.length };
  } finally {
    fs.rmSync(file, { force: true });
  }
}

const readStatus = (db) => {
  const r = db.prepare("SELECT value FROM settings WHERE key = 'backup_status'").get();
  try { return r ? JSON.parse(r.value) : {}; } catch { return {}; }
};
const saveStatus = (db, s) => db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('backup_status', ?)").run(JSON.stringify(s));

const mb = (n) => `${(n / 1024 / 1024).toFixed(2)} MB`;

// Take and send one backup now. Records the result either way; throws on failure.
async function runBackup(db, notifier, env = process.env, now = new Date()) {
  const cfg = settingsOf(env);
  const status = readStatus(db);
  const record = (fields) => { const next = { ...status, ...fields }; saveStatus(db, next); return next; };
  try {
    if (!cfg.enabled) throw new Error('Automatic backup is off. Set BACKUP_EMAIL_TO in Render → Environment.');
    if (!notifier || !notifier.configured) throw new Error('Email is not set up, so the backup has no way to leave the server. Set up email notifications first.');
    const snap = snapshot(db);
    const limit = notifier.method === 'Microsoft 365' ? GRAPH_MAX : SMTP_MAX;
    if (snap.bytes > limit) throw new Error(`The compressed backup is ${mb(snap.bytes)}, over the ${mb(limit)} email limit. Download it from Admin → Settings and ask for a larger backup option.`);
    const day = now.toISOString().slice(0, 10);
    await notifier.send({
      to: cfg.to.join(', '),
      subject: `Workforce app backup ${day}`,
      text: [
        `Attached is the daily backup of the Fager-McGee Workforce database (${day}, ${mb(snap.dbBytes)} uncompressed).`,
        'It holds employees, pay rates, the schedule and the bid board. Keep it somewhere only the people who manage the app can open.',
        'Sign-in sessions are removed from this copy. To restore, unzip it and ask whoever maintains the app to put it in place of /data/workforce.db.',
      ].join('\n\n'),
      attachments: [{ filename: snap.name, content: snap.data, contentType: 'application/gzip' }],
    });
    return record({ last_attempt: now.toISOString(), last_ok: now.toISOString(), last_day: day, last_bytes: snap.bytes, last_error: null });
  } catch (e) {
    record({ last_attempt: now.toISOString(), last_error: String(e.message || e).slice(0, 300) });
    throw e;
  }
}

// What Admin > Settings shows.
function backupStatus(db, notifier, env = process.env) {
  const cfg = settingsOf(env);
  return { enabled: cfg.enabled, email_ready: !!(notifier && notifier.configured), to: cfg.to, hour_utc: cfg.hour, ...readStatus(db) };
}

// Check every 15 minutes; send once a day, at or after the set hour, unless today's already went.
// A failed day tries again at the next check an hour or more later, so a mail outage doesn't spam.
function startBackupSchedule(db, notifier, env = process.env, log = console) {
  const cfg = settingsOf(env);
  if (!cfg.enabled) { log.log('Automatic backup: off (set BACKUP_EMAIL_TO to turn it on).'); return null; }
  const tick = async () => {
    const now = new Date();
    if (now.getUTCHours() < cfg.hour) return;
    const s = readStatus(db);
    if (s.last_day === now.toISOString().slice(0, 10)) return;
    if (s.last_attempt && now - new Date(s.last_attempt) < 60 * 60e3) return;
    try { const r = await runBackup(db, notifier, env, now); log.log(`Automatic backup sent (${mb(r.last_bytes)}).`); } catch (e) { log.error('Automatic backup failed:', e.message); }
  };
  const timer = setInterval(tick, 15 * 60e3);
  timer.unref();
  setTimeout(tick, 60e3).unref();
  log.log(`Automatic backup: on, daily after ${cfg.hour}:00 UTC to ${cfg.to.length} address(es).`);
  return timer;
}

module.exports = { runBackup, backupStatus, startBackupSchedule, snapshot, settingsOf };
