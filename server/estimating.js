'use strict';
// Estimating module: possible bids (leads), the Go / No-Go scorecard and the decision.
// Definitions follow the Opportunity & Bid History Tracker plan (Phase 1, approved Nov 19 2026).

const STATUSES = ['Lead', 'Not started', 'In progress', 'Submitted', 'Won', 'Lost', 'No award', 'Cancelled', 'Rebid', 'Passed'];
const SECTORS = ['Public – CDB', 'Public – K-12', 'Public – Higher Ed (non-CDB)', 'Public – Municipal/County', 'Healthcare – Hospital',
  'Healthcare – Medical Office/Clinic', 'Private – Industrial', 'Private – Commercial'];
const DELIVERY = ['Public hard bid', 'Private invite bid', 'Negotiated', 'Design-build', 'Budget / precon'];
const NOBID_REASONS = ['Capacity', 'Territory', 'Size fit', 'Risk / terms (LDs, schedule)', "Low odds (crowded or another GC's owner)", 'Sub coverage'];
const SOURCES = ['bids@ invite', 'SharePoint folder', 'SIBA / plan room', 'Owner or architect call', 'Public ad', 'Word of mouth', 'Other'];

// Draft scorecard from the whiteboard (Nov 20 2026). Weights are tuned in Admin; the score is the
// share of available points earned, so it stays 0–100 whatever the weights add up to.
const DEFAULT_SCORECARD = {
  questions: [
    { key: 'territory', label: 'Territory', weight: 15, gate: true, reason: 'Territory',
      good: 'Illinois south of I-64, or Jackson / Cape Girardeau, MO', poor: 'Elsewhere in MO, IN or KY, or north of I-64' },
    { key: 'size', label: 'Size & bonding', weight: 10, gate: true, reason: 'Size fit',
      good: 'Inside our size bands and bonding capacity', poor: 'Too small to carry general conditions, or over bonding' },
    { key: 'sector', label: 'Sector & self-perform', weight: 15, reason: "Low odds (crowded or another GC's owner)",
      good: 'A sector we win (K-12, CDB, healthcare) with real self-perform scope', poor: 'Unfamiliar sector, everything subbed' },
    { key: 'capacity', label: 'Capacity', weight: 15, reason: 'Capacity',
      good: 'Estimator open that week, no other bid due within 2 days, nobody out', poor: 'Two or more bids that week, or the key estimator is off' },
    { key: 'risk', label: 'Risk & terms', weight: 20, reason: 'Risk / terms (LDs, schedule)',
      good: 'Normal LDs and schedule, complete documents, known wage / DBE / VBP rules', poor: 'Heavy LDs, compressed schedule, weak documents, thin sub coverage' },
    { key: 'odds', label: 'Odds to win', weight: 20, reason: "Low odds (crowded or another GC's owner)",
      good: "Owner or architect we've won with, 4 or fewer bidders, good record vs. the likely field", poor: "Another GC's owner, crowded field, we usually lose" },
  ],
  go_at: 75,
  review_at: 50,
};
const RATING = { good: 1, ok: 0.5, poor: 0 };

// Score a set of ratings. Unrated questions earn nothing, so a partial card reads low until finished.
function scoreCard(cfg, ratings) {
  const r = ratings || {};
  let earned = 0; let total = 0; let rated = 0; let gate = null; let worst = null;
  for (const q of cfg.questions) {
    const w = Number(q.weight) || 0;
    total += w;
    if (!(r[q.key] in RATING)) continue;
    rated += 1;
    const v = RATING[r[q.key]];
    earned += w * v;
    if (q.gate && r[q.key] === 'poor' && !gate) gate = q;
    const lost = w * (1 - v);
    if (lost > 0 && (!worst || lost > worst.lost)) worst = { q, lost };
  }
  const score = total ? Math.round((earned / total) * 100) : 0;
  const complete = rated === cfg.questions.length;
  let suggestion = null;
  if (gate) suggestion = 'no_go';
  else if (complete) suggestion = score >= cfg.go_at ? 'go' : score >= cfg.review_at ? 'review' : 'no_go';
  const why = gate || (worst && worst.q) || null;
  return { score, rated, of: cfg.questions.length, complete, suggestion, gate: gate ? gate.key : null, reason: why ? why.reason : null };
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS est_bids (
  id INTEGER PRIMARY KEY,
  project TEXT NOT NULL,
  owner TEXT,
  architect TEXT,
  location TEXT,
  sector TEXT,
  delivery TEXT,
  est_value REAL,
  value_label TEXT,
  bid_date TEXT,
  bid_time TEXT,
  source TEXT,
  folder_key TEXT,
  folder_uri TEXT,
  notes TEXT,
  status TEXT NOT NULL DEFAULT 'Lead',
  scorecard TEXT,
  decision TEXT CHECK (decision IN ('go','no_go')),
  decision_score INTEGER,
  decision_reason TEXT,
  decision_note TEXT,
  decided_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  decided_at TEXT,
  created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_est_bids_status ON est_bids(status, bid_date);
`;

function getConfig(db) {
  const row = db.prepare("SELECT value FROM settings WHERE key = 'est_scorecard'").get();
  if (!row) return DEFAULT_SCORECARD;
  try {
    const saved = JSON.parse(row.value);
    // Keep the question text from the code; only weights and cut-offs are tuned in Admin.
    return {
      questions: DEFAULT_SCORECARD.questions.map((q) => ({ ...q, weight: Number.isFinite(saved.weights?.[q.key]) ? saved.weights[q.key] : q.weight })),
      go_at: Number.isFinite(saved.go_at) ? saved.go_at : DEFAULT_SCORECARD.go_at,
      review_at: Number.isFinite(saved.review_at) ? saved.review_at : DEFAULT_SCORECARD.review_at,
    };
  } catch { return DEFAULT_SCORECARD; }
}

// Bid board data store. The board page (public/estimating/board.html) was first built as a Claude
// artifact and keeps its document model: collections of JSON documents (bids, deadlines, ignored) and a
// few single documents (config/*). Two documents are built live from the app instead of stored:
// config/team (everyone in the Estimating and Pre-Con departments) and timeoff/current (their time off).
const STORE_SCHEMA = `
CREATE TABLE IF NOT EXISTS est_docs (
  coll TEXT NOT NULL,
  id TEXT NOT NULL,
  data TEXT NOT NULL,
  updated_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (coll, id)
);`;
// Deleted board documents, kept so an admin can put a bid back.
const TRASH_SCHEMA = `
CREATE TABLE IF NOT EXISTS est_trash (
  seq INTEGER PRIMARY KEY,
  coll TEXT NOT NULL,
  id TEXT NOT NULL,
  data TEXT NOT NULL,
  deleted_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  deleted_at TEXT NOT NULL DEFAULT (datetime('now')),
  restored_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  restored_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_est_trash ON est_trash(coll, id);`;
const COLLECTIONS = new Set(['bids', 'deadlines', 'ignored']);
const CONFIG_DOCS = new Set(['sharepoint', 'holidays', 'competitors', 'sync', 'team']);
const EST_DEPTS = ['estimating', 'pre-con', 'precon', 'preconstruction', 'pre-construction'];
const ID_RE = /^[A-Za-z0-9_.~:@+-]{1,200}$/;
const MAX_DOC = 256 * 1024;

// Estimating is for office logins only: the Workforce Manager, Office Staff and the Office Manager.
const estLvl = (u) => (u && u.perm ? Math.max(u.perm.est_schedule || 0, u.perm.est_gng || 0, u.perm.est_history || 0) : 0);
const canEstimateUser = (u) => estLvl(u) >= 1;

// ---- which Estimating page owns each part of a bid ---------------------------------------------
// The board is one page with three views that all save through the same store, so the server works
// out from the fields a save changes which page's edit right (Standard or higher) it needs.
const PAGE_LABEL = { est_schedule: 'Bid Board Schedule', est_gng: 'Go / No-Go', est_history: 'Bid Results & History' };
const RESULT_FIELDS = new Set(['res_our_bid', 'res_low', 'res_low_bidder', 'res_bidders', 'res_rank', 'res_tab', 'res_bids', 'alternates',
  'loss_reason', 'job_no', 'final_contract', 'res_logged_at',
  // Bid-day pricing (all optional): OH&P %, supervision months against project months, sub coverage.
  'ohp_pct', 'gc_months', 'proj_months', 'sub_bids', 'leveling', 'sub_note']);
const DECISION_FIELDS = new Set(['scorecard', 'score_notes', 'decision', 'decision_score', 'decision_note', 'decided_by', 'decided_at', 'nobid_reasons']);
const PASS_FIELDS = new Set(['nobid_reason', 'nobid_by', 'passed_winner', 'passed_amount']); // no-bid details: Go / No-Go or Results
const RESULT_STATUSES = new Set(['Won', 'Lost', 'No award', 'Cancelled', 'Rebid']);
const DECISION_STATUSES = new Set(['Lead', 'Passed']);
// Adding or removing a bid at all: the Schedule (bids from SharePoint) or Go / No-Go (possible bids).
const BID_ITSELF = ['est_schedule', 'est_gng'];
// Dollar fields whose every change goes in the activity log.
const MONEY_FIELDS = ['rom', 'published_ceiling', 'value_label', 'res_our_bid', 'res_low', 'final_contract', 'passed_amount', 'res_bids'];

const isBlank = (v) => v === undefined || v === null || v === '' || (Array.isArray(v) && !v.length)
  || (typeof v === 'object' && !Array.isArray(v) && !Object.keys(v).length);
const same = (a, b) => (isBlank(a) && isBlank(b)) || JSON.stringify(a) === JSON.stringify(b);

// Pages (any one of them is enough) whose edit right a change to this field needs.
function pagesFor(coll, field, from, to) {
  if (coll === 'bids') {
    if (RESULT_FIELDS.has(field)) return ['est_history'];
    if (DECISION_FIELDS.has(field)) return ['est_gng'];
    if (PASS_FIELDS.has(field)) return ['est_gng', 'est_history'];
    if (field === 'status') {
      if (RESULT_STATUSES.has(from) || RESULT_STATUSES.has(to)) return ['est_history'];
      if (DECISION_STATUSES.has(from) || DECISION_STATUSES.has(to)) return ['est_gng'];
      return ['est_schedule', 'est_history']; // Not started / In progress / Submitted
    }
    return BID_ITSELF; // project facts: dates, owner, team, ROM, notes, ...
  }
  if (coll === 'config' && field === '*competitors') return ['est_gng', 'est_history'];
  return ['est_schedule']; // deadlines, ignored folders, SharePoint / sync / team / holiday settings
}

// The fields that differ between two versions of a document (either may be null: create / delete).
function changedFields(cur, next) {
  const a = cur || {}; const b = next || {};
  return [...new Set([...Object.keys(a), ...Object.keys(b)])].filter((k) => !same(a[k], b[k]));
}

// Pages whose edit right this write needs but the user lacks (empty = allowed).
function missingPages(user, coll, id, cur, next) {
  const has = (t) => ((user && user.perm && user.perm[t]) || 0) >= 2;
  const needs = [];
  if (coll === 'bids') {
    if (!cur || !next) needs.push(BID_ITSELF);
    for (const k of changedFields(cur, next)) needs.push(pagesFor('bids', k, cur ? cur[k] : undefined, next ? next[k] : undefined));
  } else if (coll === 'config' && id === 'competitors') needs.push(pagesFor('config', '*competitors'));
  else needs.push(pagesFor(coll));
  const missing = new Set();
  for (const any of needs) if (!any.some(has)) missing.add(any[0]);
  return [...missing];
}

function moneyChanges(cur, next) {
  const out = {};
  for (const k of MONEY_FIELDS) {
    const a = cur ? cur[k] : undefined; const b = next ? next[k] : undefined;
    if (!same(a, b)) out[k] = { from: isBlank(a) ? null : a, to: isBlank(b) ? null : b };
  }
  return out;
}

function mountEstimating(api, db, h) {
  const { audit, bad, num, int, HttpError, adminOnly } = h;
  const importOnly = h.importOnly || adminOnly;
  const appAdmin = h.appAdmin || adminOnly;
  // Reading the board needs Read only on any estimating page; saving needs Standard on one of them,
  // and then on the page that owns what the save changes (see missingPages).
  const canEditEst = (req, res, next) => (estLvl(req.user) >= 2 ? next() : res.status(403).json({ error: 'You can view the bid board but not change it.' }));
  db.exec(SCHEMA);
  db.exec(STORE_SCHEMA);
  db.exec(TRASH_SCHEMA);
  migrateLeads(db);
  const canEstimate = (req, res, next) => (canEstimateUser(req.user) ? next() : res.status(403).json({ error: 'Estimating is for office staff.' }));

  const getDoc = db.prepare('SELECT data FROM est_docs WHERE coll = ? AND id = ?');
  const putDoc = db.prepare(`INSERT INTO est_docs (coll, id, data, updated_by, updated_at) VALUES (?, ?, ?, ?, datetime('now'))
    ON CONFLICT (coll, id) DO UPDATE SET data = excluded.data, updated_by = excluded.updated_by, updated_at = excluded.updated_at`);
  const read = (coll, id) => { const r = getDoc.get(coll, id); return r ? JSON.parse(r.data) : null; };
  const write = (req, coll, id, data) => {
    const text = JSON.stringify(data);
    if (text.length > MAX_DOC) throw new HttpError(413, 'That document is too large.');
    putDoc.run(coll, id, text, req.user ? req.user.id : null);
  };
  // Refuse a save or delete that touches a page the user can only view.
  const guard = (req, coll, id, cur, next) => {
    const miss = missingPages(req.user, coll, id, cur, next);
    if (miss.length) {
      const names = miss.map((t) => PAGE_LABEL[t]).join(' and ');
      throw new HttpError(403, `You can view ${names} but not change it. Ask the Workforce Manager for access.`, { pages: miss.map((t) => PAGE_LABEL[t]) });
    }
  };
  // Every change to a bid's dollar amounts goes in the activity log: old and new value, who, when.
  const logMoney = (req, id, cur, next) => {
    const changes = moneyChanges(cur, next);
    if (Object.keys(changes).length) audit(req, 'amounts', 'est_bid', null, { id, project: (next || cur || {}).project, changes });
  };
  // Deletes keep a copy an admin can put back (Admin > Deleted bids).
  const trashIns = db.prepare('INSERT INTO est_trash (coll, id, data, deleted_by) VALUES (?, ?, ?, ?)');
  const trashBack = db.prepare(`UPDATE est_trash SET restored_at = datetime('now'), restored_by = ? WHERE coll = ? AND id = ? AND restored_at IS NULL`);
  const body = (req) => {
    const b = req.body;
    if (!b || typeof b !== 'object' || Array.isArray(b)) throw bad('Send a JSON object.');
    return b;
  };
  const checkId = (id) => { if (!ID_RE.test(String(id || ''))) throw bad('Invalid document id.'); return String(id); };
  // Which stored document a path names: collections/<id> or config/<name> or timeoff/current.
  function target(coll, id) {
    checkId(id);
    if (COLLECTIONS.has(coll)) return [coll, id];
    if (coll === 'config' && CONFIG_DOCS.has(id)) return ['config', id];
    if (coll === 'timeoff' && id === 'current') return ['timeoff', id];
    throw new HttpError(404, 'Unknown board document.');
  }

  // Estimators: the board's saved list first (keeps each person's badge colour), then anyone else in
  // the Estimating / Pre-Con departments, so a new estimator shows up without any setup.
  function liveTeam() {
    const people = db.prepare("SELECT first_name, last_name, department FROM employees WHERE active = 1 AND employee_type IN ('staff','project_manager') ORDER BY last_name, first_name").all()
      .filter((e) => EST_DEPTS.includes(String(e.department || '').trim().toLowerCase())).map((e) => `${e.first_name} ${e.last_name}`);
    const saved = (read('config', 'team')?.estimators || []).map((e) => e.name).filter(Boolean);
    const names = saved.slice();
    for (const n of people) if (!names.some((x) => x.toLowerCase() === n.toLowerCase())) names.push(n);
    return { estimators: names.map((name) => ({ name })) };
  }
  function liveTimeOff() {
    const t = new Date();
    const start = new Date(t.getTime() - 45 * 864e5).toISOString().slice(0, 10);
    const end = new Date(t.getTime() + 350 * 864e5).toISOString().slice(0, 10);
    const days = db.prepare(`SELECT t.off_date AS date, e.first_name, e.last_name, e.department, t.reason AS type, t.hours, t.status
      FROM time_off t JOIN employees e ON e.id = t.employee_id
      WHERE t.status IN ('approved','pending') AND t.off_date BETWEEN ? AND ? AND e.active = 1 ORDER BY t.off_date`).all(start, end)
      .filter((r) => EST_DEPTS.includes(String(r.department || '').trim().toLowerCase()))
      .map((r) => ({ date: r.date, name: `${r.first_name} ${r.last_name}`, type: r.type || '', hours: Number(r.hours) || 8, status: r.status }));
    return { days, start, end, departments: 'Estimating,Pre-Con', fetchedAt: new Date().toISOString(), source: 'FM Workforce' };
  }

  api.get('/estimating/config', canEstimate, (_req, res) => {
    res.json({ scorecard: getConfig(db), statuses: STATUSES, sectors: SECTORS, delivery: DELIVERY, nobid_reasons: NOBID_REASONS, sources: SOURCES });
  });

  api.put('/estimating/config', adminOnly, (req, res) => {
    const b = req.body || {};
    const weights = {};
    for (const q of DEFAULT_SCORECARD.questions) {
      const w = num(b.weights?.[q.key]);
      if (w === null || Number.isNaN(w) || w < 0 || w > 100) throw bad(`${q.label} weight must be 0–100.`);
      weights[q.key] = w;
    }
    if (!Object.values(weights).some((w) => w > 0)) throw bad('At least one question needs a weight.');
    const goAt = int(b.go_at); const reviewAt = int(b.review_at);
    if (goAt === null || reviewAt === null || reviewAt < 0 || goAt > 100 || reviewAt >= goAt) throw bad('Cut-offs: "your call" must start below "suggested Go", both 0–100.');
    db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('est_scorecard', ?)").run(JSON.stringify({ weights, go_at: goAt, review_at: reviewAt }));
    audit(req, 'update', 'est_scorecard', null, { weights, go_at: goAt, review_at: reviewAt });
    res.json(getConfig(db));
  });

  // ---- the board's document store ----
  api.get('/estimating/store/:coll', canEstimate, (req, res) => {
    const { coll } = req.params;
    if (!COLLECTIONS.has(coll)) throw new HttpError(404, 'Unknown board collection.');
    res.json(db.prepare('SELECT id, data FROM est_docs WHERE coll = ? ORDER BY id').all(coll).map((r) => ({ id: r.id, data: JSON.parse(r.data) })));
  });
  api.get('/estimating/store/:coll/:id', canEstimate, (req, res) => {
    const [coll, id] = target(req.params.coll, req.params.id);
    if (coll === 'config' && id === 'team') return res.json({ id, data: liveTeam() });
    if (coll === 'timeoff') return res.json({ id, data: liveTimeOff() });
    res.json({ id, data: read(coll, id) });
  });
  api.put('/estimating/store/:coll/:id', canEditEst, (req, res) => {
    const [coll, id] = target(req.params.coll, req.params.id);
    if (coll === 'timeoff') return res.json({ id }); // built from the app's time off; nothing to store
    const next = body(req); const cur = read(coll, id);
    guard(req, coll, id, cur, next);
    write(req, coll, id, next);
    if (!cur) trashBack.run(req.user.id, coll, id); // put back (e.g. the board's Undo after a delete)
    if (coll === 'bids') { audit(req, cur ? 'save' : 'create', 'est_bid', null, { id, project: next.project }); logMoney(req, id, cur, next); }
    res.json({ id });
  });
  api.patch('/estimating/store/:coll/:id', canEditEst, (req, res) => {
    const [coll, id] = target(req.params.coll, req.params.id);
    if (coll === 'timeoff') return res.json({ id });
    const cur = read(coll, id);
    if (!cur) throw new HttpError(404, 'That item is no longer on the board.');
    const patch = body(req); const next = { ...cur, ...patch };
    guard(req, coll, id, cur, next);
    write(req, coll, id, next);
    if (coll === 'bids' && ('status' in patch || 'decision' in patch)) audit(req, 'update', 'est_bid', null, { id, status: patch.status, decision: patch.decision });
    if (coll === 'bids') logMoney(req, id, cur, next);
    res.json({ id });
  });
  api.post('/estimating/store/:coll', canEditEst, (req, res) => {
    const { coll } = req.params;
    if (!COLLECTIONS.has(coll)) throw new HttpError(404, 'Unknown board collection.');
    const id = require('node:crypto').randomBytes(10).toString('base64url');
    const next = body(req);
    guard(req, coll, id, null, next);
    write(req, coll, id, next);
    if (coll === 'bids') logMoney(req, id, null, next);
    res.json({ id });
  });
  api.delete('/estimating/store/:coll/:id', canEditEst, (req, res) => {
    const [coll, id] = target(req.params.coll, req.params.id);
    const cur = read(coll, id);
    if (cur) {
      guard(req, coll, id, cur, null);
      db.exec('BEGIN');
      try {
        trashIns.run(coll, id, JSON.stringify(cur), req.user.id);
        db.prepare('DELETE FROM est_docs WHERE coll = ? AND id = ?').run(coll, id);
        db.exec('COMMIT');
      } catch (e) { db.exec('ROLLBACK'); throw e; }
    }
    if (coll === 'bids' && cur) audit(req, 'delete', 'est_bid', null, { id, project: cur.project, recoverable: true });
    res.json({ id });
  });

  // ---- deleted bids (admin) ----
  // Each delete keeps a copy. A bid's pre-bid events deleted with it come back with it.
  api.get('/estimating/trash', appAdmin, (_req, res) => {
    const rows = db.prepare(`SELECT t.seq, t.coll, t.id, t.data, t.deleted_at, t.restored_at, u.name AS deleted_by_name, r.name AS restored_by_name,
        EXISTS (SELECT 1 FROM est_docs d WHERE d.coll = t.coll AND d.id = t.id) AS on_board
      FROM est_trash t LEFT JOIN users u ON u.id = t.deleted_by LEFT JOIN users r ON r.id = t.restored_by
      WHERE t.coll = 'bids' ORDER BY t.seq DESC LIMIT 500`).all();
    res.json(rows.map((r) => {
      let d = {}; try { d = JSON.parse(r.data); } catch { d = {}; }
      return { seq: r.seq, id: r.id, project: d.project || r.id, status: d.status || '', bid_date: d.bid_date || '', our_bid: d.res_our_bid || null,
        deleted_at: r.deleted_at, deleted_by: r.deleted_by_name || '', restored_at: r.restored_at, restored_by: r.restored_by_name || '', on_board: !!r.on_board };
    }));
  });
  api.post('/estimating/trash/:seq/restore', appAdmin, (req, res) => {
    const row = db.prepare("SELECT * FROM est_trash WHERE seq = ? AND coll = 'bids'").get(int(req.params.seq));
    if (!row) throw new HttpError(404, 'That deleted bid was not found.');
    if (read('bids', row.id)) throw new HttpError(409, 'A bid with that ID is already on the board, so nothing was changed.');
    const data = JSON.parse(row.data);
    // Its events: deadlines for this bid deleted within a few minutes of it and not back already.
    const evs = db.prepare(`SELECT seq, id, data FROM est_trash WHERE coll = 'deadlines' AND restored_at IS NULL
        AND ABS(strftime('%s', deleted_at) - strftime('%s', ?)) <= 300`).all(row.deleted_at)
      .filter((e) => { try { return JSON.parse(e.data).bid_id === row.id; } catch { return false; } })
      .filter((e) => !read('deadlines', e.id));
    db.exec('BEGIN');
    try {
      write(req, 'bids', row.id, data);
      trashBack.run(req.user.id, 'bids', row.id);
      for (const e of evs) { write(req, 'deadlines', e.id, JSON.parse(e.data)); trashBack.run(req.user.id, 'deadlines', e.id); }
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
    audit(req, 'restore', 'est_bid', null, { id: row.id, project: data.project, events: evs.length });
    res.json({ id: row.id, project: data.project, events: evs.length });
  });

  // One-time load of the Claude bid board's data: { docs: [{ coll, id, data }] }. Existing documents
  // with the same id are replaced, so running it again is safe.
  api.post('/estimating/import', importOnly, (req, res) => {
    const docs = Array.isArray(req.body?.docs) ? req.body.docs : null;
    if (!docs || !docs.length) throw bad('Nothing to import.');
    const counts = {};
    db.exec('BEGIN');
    try {
      for (const d of docs) {
        const [coll, id] = target(String(d.coll || ''), d.id);
        if (coll === 'timeoff') continue;
        if (!d.data || typeof d.data !== 'object' || Array.isArray(d.data)) throw bad(`Document ${coll}/${id} has no data.`);
        write(req, coll, id, d.data);
        counts[coll] = (counts[coll] || 0) + 1;
      }
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
    audit(req, 'import', 'est_board', null, counts);
    res.json({ imported: counts });
  });
}

// Possible bids saved by the first Estimating screen (#43) move onto the board as Lead / Not started /
// Passed bids, keeping their scorecard and decision.
function migrateLeads(db) {
  const rows = db.prepare('SELECT b.*, u.name AS decided_by_name FROM est_bids b LEFT JOIN users u ON u.id = b.decided_by').all();
  if (!rows.length) return;
  const ins = db.prepare('INSERT OR IGNORE INTO est_docs (coll, id, data) VALUES (?, ?, ?)');
  db.exec('BEGIN');
  try {
    for (const r of rows) {
      let ratings = {}; try { ratings = JSON.parse(r.scorecard || '{}').ratings || {}; } catch { ratings = {}; }
      const data = {
        id: '', project: r.project, owner: r.owner || '', architect: r.architect || '', location: r.location || '', sector: r.sector || '', delivery: r.delivery || '',
        bid_date: r.bid_date || '', bid_time: r.bid_time || '', published_ceiling: r.est_value, value_label: r.value_label || (r.est_value ? `$${Math.round(r.est_value).toLocaleString('en-US')}` : 'Not published'),
        source: r.source || '', notes: r.notes || '', status: r.status, team: [], estimator: '', scorecard: { ratings },
        decision: r.decision, decision_score: r.decision_score, decision_note: r.decision_note || '', decided_by: r.decided_by_name || '', decided_at: r.decided_at ? `${r.decided_at.replace(' ', 'T')}Z` : '',
        nobid_reason: r.decision === 'no_go' ? r.decision_reason || '' : '', nobid_by: r.decision === 'no_go' ? r.decided_by_name || '' : '',
      };
      ins.run('bids', `APP-${r.id}`, JSON.stringify(data));
    }
    db.exec('DELETE FROM est_bids');
    db.exec('COMMIT');
  } catch (e) { db.exec('ROLLBACK'); throw e; }
}

module.exports = { mountEstimating, scoreCard, canEstimateUser, missingPages, moneyChanges, DEFAULT_SCORECARD, STATUSES, NOBID_REASONS };
