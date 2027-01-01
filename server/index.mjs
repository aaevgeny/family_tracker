import { createServer } from 'node:http';
import { createHash, randomBytes, scryptSync, timingSafeEqual, randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { mkdir, readFile, writeFile, unlink } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { extname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));
const DATA_DIR = resolve(process.env.DATA_DIR || join(ROOT, 'data'));
const UPLOAD_DIR = resolve(DATA_DIR, 'uploads');
const DB_PATH = resolve(DATA_DIR, 'ugovorovka.sqlite');
const PORT = Number(process.env.PORT || 8080);
const FAMILY_ZONE = process.env.FAMILY_TIME_ZONE || 'Europe/Moscow';
const SESSION_DAYS = 30;
const MAX_JSON = 3 * 1024 * 1024;
const allowedOrigins = new Set((process.env.APP_ORIGINS || 'capacitor://localhost,http://localhost,https://localhost').split(',').map(x => x.trim()).filter(Boolean));
await mkdir(UPLOAD_DIR, { recursive: true });
const db = new DatabaseSync(DB_PATH);
db.exec('PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;');
db.exec(`
CREATE TABLE IF NOT EXISTS families (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, join_hash TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
 id TEXT PRIMARY KEY, display_name TEXT NOT NULL, email TEXT UNIQUE COLLATE NOCASE,
 password_hash TEXT, pin_hash TEXT, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS memberships (
 user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 family_id TEXT NOT NULL REFERENCES families(id) ON DELETE CASCADE,
 role TEXT NOT NULL CHECK(role IN ('adult','child')), created_at TEXT NOT NULL,
 PRIMARY KEY(user_id, family_id)
);
CREATE TABLE IF NOT EXISTS sessions (
 token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 expires_at TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS task_series (
 id TEXT PRIMARY KEY, family_id TEXT NOT NULL REFERENCES families(id) ON DELETE CASCADE,
 child_id TEXT NOT NULL REFERENCES users(id), created_by TEXT NOT NULL REFERENCES users(id),
 title TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', cadence TEXT NOT NULL,
 points INTEGER NOT NULL CHECK(points BETWEEN 1 AND 100), proof_mode TEXT NOT NULL CHECK(proof_mode IN ('OFF','OPTIONAL','REQUIRED')),
 status TEXT NOT NULL CHECK(status IN ('OFFERED','ACTIVE','PAUSED','ENDED','DECLINED')),
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tasks (
 id TEXT PRIMARY KEY, family_id TEXT NOT NULL REFERENCES families(id) ON DELETE CASCADE,
 child_id TEXT NOT NULL REFERENCES users(id), created_by TEXT NOT NULL REFERENCES users(id),
 series_id TEXT REFERENCES task_series(id) ON DELETE CASCADE, occurrence_date TEXT,
 title TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', points INTEGER NOT NULL CHECK(points BETWEEN 1 AND 100),
 proof_mode TEXT NOT NULL CHECK(proof_mode IN ('OFF','OPTIONAL','REQUIRED')),
 status TEXT NOT NULL CHECK(status IN ('OFFERED','ACTIVE','SUBMITTED','APPROVED','RETURNED','DECLINED')),
 proof_path TEXT, submission_note TEXT NOT NULL DEFAULT '', review_note TEXT NOT NULL DEFAULT '',
 due_date TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
 UNIQUE(series_id, occurrence_date)
);
CREATE INDEX IF NOT EXISTS tasks_family_status ON tasks(family_id, status, updated_at);
CREATE TABLE IF NOT EXISTS transactions (
 id TEXT PRIMARY KEY, family_id TEXT NOT NULL REFERENCES families(id) ON DELETE CASCADE,
 child_id TEXT NOT NULL REFERENCES users(id), task_id TEXT REFERENCES tasks(id),
 reward_request_id TEXT, amount INTEGER NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('TASK','REWARD','ADJUSTMENT')),
 label TEXT NOT NULL, created_by TEXT NOT NULL REFERENCES users(id), created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rewards (
 id TEXT PRIMARY KEY, family_id TEXT NOT NULL REFERENCES families(id) ON DELETE CASCADE,
 title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', cost INTEGER NOT NULL CHECK(cost BETWEEN 1 AND 10000),
 enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reward_requests (
 id TEXT PRIMARY KEY, family_id TEXT NOT NULL REFERENCES families(id) ON DELETE CASCADE,
 child_id TEXT NOT NULL REFERENCES users(id), reward_id TEXT NOT NULL REFERENCES rewards(id),
 status TEXT NOT NULL CHECK(status IN ('OPEN','APPROVED','DISCUSS','NEEDS_TOKENS','CANCELLED')),
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS one_open_reward_per_child ON reward_requests(child_id, reward_id) WHERE status='OPEN';
CREATE TABLE IF NOT EXISTS requests (
 id TEXT PRIMARY KEY, family_id TEXT NOT NULL REFERENCES families(id) ON DELETE CASCADE,
 author_id TEXT NOT NULL REFERENCES users(id), recipient_id TEXT NOT NULL REFERENCES users(id),
 title TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
 status TEXT NOT NULL CHECK(status IN ('OPEN','AGREED','DISCUSS','DECLINED','DONE','CANCELLED')),
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS personal_goals (
 id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 title TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS personal_entries (
 id TEXT PRIMARY KEY, goal_id TEXT NOT NULL REFERENCES personal_goals(id) ON DELETE CASCADE,
 owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, entry_date TEXT NOT NULL, created_at TEXT NOT NULL,
 UNIQUE(goal_id, entry_date)
);
`);

const now = () => new Date().toISOString();
const id = () => randomUUID();
const sha = value => createHash('sha256').update(value).digest('hex');
const pinHash = value => { const salt=randomBytes(16).toString('hex'); return `scrypt$${salt}$${scryptSync(value,salt,64).toString('hex')}`; };
const passwordHash = value => {
  const salt = randomBytes(16).toString('hex');
  return `scrypt$${salt}$${scryptSync(value, salt, 64).toString('hex')}`;
};
const checkPassword = (value, stored) => {
  const [, salt, hash] = String(stored || '').split('$');
  if (!salt || !hash) return false;
  const actual = scryptSync(value, salt, 64);
  const expected = Buffer.from(hash, 'hex');
  return actual.length === expected.length && timingSafeEqual(actual, expected);
};
const checkPin = (value, stored) => {
  const [, salt, hash] = String(stored || '').split('$'); if (!salt || !hash) return false;
  const actual=scryptSync(value,salt,64), expected=Buffer.from(hash,'hex');
  return actual.length===expected.length && timingSafeEqual(actual,expected);
};
const makeCode = () => randomBytes(5).toString('hex').toUpperCase();
const localDate = () => new Intl.DateTimeFormat('en-CA', { timeZone: FAMILY_ZONE, year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date());
const daysFromIso = date => new Date(`${date}T12:00:00Z`).getUTCDay();
const dueByCadence = (cadence, date) => cadence === 'DAILY' || (cadence === 'WEEKDAYS' && ![0, 6].includes(daysFromIso(date))) || (cadence === 'WEEKLY' && daysFromIso(date) === 6);
const stmt = sql => db.prepare(sql);
const sessionInsert = stmt('INSERT INTO sessions(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)');
function issueSession(userId) {
  const token = randomBytes(32).toString('base64url');
  const expires = new Date(Date.now() + SESSION_DAYS * 86400000).toISOString();
  sessionInsert.run(sha(token), userId, expires, now());
  return token;
}
function membership(userId) {
  return stmt(`SELECT u.id,u.display_name AS displayName,u.email,m.family_id AS familyId,m.role,f.name AS familyName
    FROM users u JOIN memberships m ON m.user_id=u.id JOIN families f ON f.id=m.family_id WHERE u.id=? LIMIT 1`).get(userId);
}
function balance(familyId, childId) {
  return Number(stmt('SELECT COALESCE(SUM(amount),0) AS balance FROM transactions WHERE family_id=? AND child_id=?').get(familyId, childId).balance);
}
function seedRewards(familyId) {
  const insert = stmt('INSERT INTO rewards(id,family_id,title,description,cost,created_at) VALUES(?,?,?,?,?,?)');
  insert.run(id(), familyId, 'Выбрать семейный фильм', 'Один вечер — твой выбор', 80, now());
  insert.run(id(), familyId, 'Мороженое вместе', 'Прогулка и любимый вкус', 140, now());
  insert.run(id(), familyId, 'Набор для творчества', 'Выбираем вместе', 260, now());
}
function ensureOccurrences(familyId, childId) {
  const date = localDate();
  const series = stmt("SELECT * FROM task_series WHERE family_id=? AND child_id=? AND status='ACTIVE'").all(familyId, childId);
  const insert = stmt(`INSERT OR IGNORE INTO tasks(id,family_id,child_id,created_by,series_id,occurrence_date,title,detail,points,proof_mode,status,due_date,created_at,updated_at)
    VALUES(?,?,?,?,?,?,?,?,?,?, 'ACTIVE', ?,?,?)`);
  for (const item of series) if (dueByCadence(item.cadence, date)) {
    insert.run(id(), familyId, childId, item.created_by, item.id, date, item.title, item.detail, item.points, item.proof_mode, date, now(), now());
  }
}
function send(res, status, data, headers = {}) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers });
  res.end(JSON.stringify(data));
}
function fail(status, code, message) { const error = new Error(message); error.status = status; error.code = code; return error; }
function cleanString(value, max, field, min = 1) {
  const result = String(value ?? '').trim();
  if (result.length < min || result.length > max) throw fail(400, 'INVALID_INPUT', `${field}: ожидается от ${min} до ${max} символов`);
  return result;
}
async function readJson(req) {
  const parts = []; let size = 0;
  for await (const part of req) { size += part.length; if (size > MAX_JSON) throw fail(413, 'BODY_TOO_LARGE', 'Запрос слишком большой'); parts.push(part); }
  if (!size) return {};
  try { return JSON.parse(Buffer.concat(parts).toString('utf8')); } catch { throw fail(400, 'INVALID_JSON', 'Некорректный JSON'); }
}
const authHits = new Map();
function limitAuth(req) {
  const key = req.socket.remoteAddress || 'unknown'; const current = authHits.get(key); const time = Date.now();
  if (!current || time - current.started > 15 * 60_000) { authHits.set(key, { started: time, count: 1 }); return; }
  current.count++; if (current.count > 30) throw fail(429, 'TRY_LATER', 'Слишком много попыток. Попробуйте через 15 минут.');
}
function transaction(fn) { db.exec('BEGIN IMMEDIATE'); try { const result = fn(); db.exec('COMMIT'); return result; } catch (error) { db.exec('ROLLBACK'); throw error; } }
async function handle(req, res) {
  const origin = req.headers.origin;
  const forwardedHost=String(req.headers['x-forwarded-host']||req.headers.host||'').split(',')[0].trim();
  const forwardedProto=String(req.headers['x-forwarded-proto']||(req.socket.encrypted?'https':'http')).split(',')[0].trim();
  let sameOrigin=false;try{sameOrigin=new URL(origin).origin===`${forwardedProto}://${forwardedHost}`;}catch{}
  if (origin && (allowedOrigins.has(origin)||sameOrigin)) {
    res.setHeader('access-control-allow-origin', origin);
    res.setHeader('vary', 'Origin');
    res.setHeader('access-control-allow-headers', 'authorization,content-type');
    res.setHeader('access-control-allow-methods', 'GET,POST,PATCH,DELETE,OPTIONS');
  } else if (origin) return send(res, 403, { code: 'ORIGIN_DENIED', error: 'Origin is not allowed' });
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
  const url = new URL(req.url, 'http://localhost'); const path = url.pathname;
  try {
    if (path.startsWith('/api/')) {
      if (req.method === 'GET' && path === '/api/health') return send(res,200,{ok:true,service:'ugovorovka'});
      if (req.method === 'POST' && ['/api/auth/register','/api/auth/login','/api/auth/child'].includes(path)) limitAuth(req);
      if (req.method === 'POST' && path === '/api/auth/register') {
        const body = await readJson(req);
        const familyName = cleanString(body.familyName, 70, 'Имя семьи');
        const displayName = cleanString(body.displayName, 60, 'Имя взрослого');
        const email = cleanString(body.email, 254, 'Email').toLowerCase();
        const password = cleanString(body.password, 200, 'Пароль', 10);
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw fail(400, 'INVALID_EMAIL', 'Проверьте адрес электронной почты');
        const familyId = id(), userId = id(), code = makeCode(), time = now();
        try { transaction(() => {
          stmt('INSERT INTO families(id,name,join_hash,created_at) VALUES(?,?,?,?)').run(familyId, familyName, sha(code), time);
          stmt('INSERT INTO users(id,display_name,email,password_hash,created_at) VALUES(?,?,?,?,?)').run(userId, displayName, email, passwordHash(password), time);
          stmt('INSERT INTO memberships(user_id,family_id,role,created_at) VALUES(?,?,?,?)').run(userId, familyId, 'adult', time);
          seedRewards(familyId);
        }); } catch(error) { if(String(error.message).includes('users.email')) throw fail(409,'EMAIL_IN_USE','Аккаунт с этой почтой уже есть'); throw error; }
        return send(res, 201, { token: issueSession(userId), user: membership(userId), joinCode: code });
      }
      if (req.method === 'POST' && path === '/api/auth/login') {
        const body = await readJson(req); const email = cleanString(body.email, 254, 'Email').toLowerCase(); const password = cleanString(body.password, 200, 'Пароль');
        const user = stmt('SELECT * FROM users WHERE email=? COLLATE NOCASE').get(email);
        if (!user || !checkPassword(password, user.password_hash)) throw fail(401, 'BAD_LOGIN', 'Почта или пароль не подошли');
        return send(res, 200, { token: issueSession(user.id), user: membership(user.id) });
      }
      if (req.method === 'POST' && path === '/api/auth/child') {
        const body = await readJson(req); const code = cleanString(body.familyCode, 16, 'Код семьи').toUpperCase();
        const name = cleanString(body.displayName, 60, 'Имя ребёнка'); const pin = String(body.pin ?? '');
        if (!/^\d{6}$/.test(pin)) throw fail(400, 'INVALID_PIN', 'PIN должен состоять из 6 цифр');
        const family = stmt('SELECT * FROM families WHERE join_hash=?').get(sha(code));
        if (!family) throw fail(401, 'BAD_FAMILY_CODE', 'Код семьи не найден или уже изменён');
        let user = stmt("SELECT u.* FROM users u JOIN memberships m ON m.user_id=u.id WHERE m.family_id=? AND m.role='child' AND lower(u.display_name)=lower(?)").get(family.id, name);
        if (user) {
          if (!checkPin(pin, user.pin_hash)) throw fail(401, 'BAD_PIN', 'Имя или PIN не подошли');
        } else {
          user = { id: id(), display_name: name };
          transaction(() => {
            stmt('INSERT INTO users(id,display_name,pin_hash,created_at) VALUES(?,?,?,?)').run(user.id, name, pinHash(pin), now());
            stmt('INSERT INTO memberships(user_id,family_id,role,created_at) VALUES(?,?,?,?)').run(user.id, family.id, 'child', now());
          });
        }
        return send(res, 201, { token: issueSession(user.id), user: membership(user.id) });
      }
      const token = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
      const current = token ? stmt('SELECT user_id AS userId FROM sessions WHERE token_hash=? AND expires_at>?').get(sha(token), now()) : null;
      if (!current) throw fail(401, 'AUTH_REQUIRED', 'Войдите в семейный аккаунт');
      const actor = membership(current.userId);
      if (req.method === 'GET' && path === '/api/session') return send(res, 200, { user: actor });
      if (req.method === 'POST' && path === '/api/auth/logout') { stmt('DELETE FROM sessions WHERE token_hash=?').run(sha(token)); return send(res, 200, { ok: true }); }
      const body = ['POST','PATCH','PUT'].includes(req.method) ? await readJson(req) : {};
      const parent = () => { if (actor.role !== 'adult') throw fail(403, 'PARENT_ONLY', 'Это действие доступно взрослому'); };
      const child = () => { if (actor.role !== 'child') throw fail(403, 'CHILD_ONLY', 'Это действие доступно ребёнку'); };
      const childInFamily = childId => {
        const found = stmt("SELECT u.id,u.display_name AS displayName FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.family_id=? AND m.role='child' AND u.id=?").get(actor.familyId, childId);
        if (!found) throw fail(404, 'CHILD_NOT_FOUND', 'Ребёнок не найден в этой семье'); return found;
      };
      if (req.method === 'POST' && path === '/api/family/join-code') {
        parent(); const code = makeCode(); stmt('UPDATE families SET join_hash=? WHERE id=?').run(sha(code), actor.familyId); return send(res, 200, { joinCode: code });
      }
      if (req.method === 'POST' && path.startsWith('/api/family/children/') && path.endsWith('/reset-pin')) {
        parent(); const childId=path.split('/')[4]; childInFamily(childId); const pin=String(body.pin||'');
        if(!/^\d{6}$/.test(pin)) throw fail(400,'INVALID_PIN','PIN должен состоять из 6 цифр');
        transaction(()=>{stmt('UPDATE users SET pin_hash=? WHERE id=?').run(pinHash(pin),childId);stmt('DELETE FROM sessions WHERE user_id=?').run(childId);}); return send(res,200,{ok:true});
      }
      if (req.method === 'GET' && path === '/api/family') {
        const children = stmt("SELECT u.id,u.display_name AS displayName FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.family_id=? AND m.role='child' ORDER BY m.created_at").all(actor.familyId);
        const childId = actor.role === 'child' ? actor.id : (url.searchParams.get('childId') || children[0]?.id || null);
        if (actor.role === 'adult' && childId) childInFamily(childId);
        if (childId) ensureOccurrences(actor.familyId, childId);
        const tasks = childId ? stmt("SELECT t.*,s.cadence FROM tasks t LEFT JOIN task_series s ON s.id=t.series_id WHERE t.family_id=? AND t.child_id=? ORDER BY CASE t.status WHEN 'SUBMITTED' THEN 0 WHEN 'OFFERED' THEN 1 WHEN 'RETURNED' THEN 2 ELSE 3 END,t.updated_at DESC LIMIT 100").all(actor.familyId, childId) : [];
        const series = childId ? stmt('SELECT * FROM task_series WHERE family_id=? AND child_id=? ORDER BY created_at DESC LIMIT 50').all(actor.familyId, childId) : [];
        const rewards = stmt('SELECT id,title,description,cost FROM rewards WHERE family_id=? AND enabled=1 ORDER BY cost').all(actor.familyId);
        const requests = childId ? (actor.role==='child'
          ? stmt("SELECT r.*,u.display_name AS authorName FROM requests r JOIN users u ON u.id=r.author_id WHERE r.family_id=? AND ((r.recipient_id=? AND r.status IN ('OPEN','AGREED','DISCUSS','DECLINED','DONE')) OR (r.author_id=? AND r.status IN ('OPEN','AGREED','DISCUSS','DECLINED','DONE','CANCELLED'))) ORDER BY r.created_at DESC LIMIT 50").all(actor.familyId,actor.id,actor.id)
          : stmt("SELECT r.*,u.display_name AS authorName FROM requests r JOIN users u ON u.id=r.author_id WHERE r.family_id=? AND ((r.author_id=? AND r.status IN ('OPEN','AGREED','DISCUSS','DECLINED','DONE','CANCELLED')) OR (r.recipient_id=? AND r.status IN ('OPEN','AGREED','DISCUSS','DECLINED','DONE'))) ORDER BY r.created_at DESC LIMIT 50").all(actor.familyId,childId,childId)) : [];
        const rewardRequests = childId ? (actor.role==='adult'
          ? stmt("SELECT rr.*,rw.title,rw.cost,u.display_name AS childName FROM reward_requests rr JOIN rewards rw ON rw.id=rr.reward_id JOIN users u ON u.id=rr.child_id WHERE rr.family_id=? AND rr.child_id=? AND rr.status IN ('OPEN','DISCUSS','NEEDS_TOKENS') ORDER BY rr.created_at DESC").all(actor.familyId, childId)
          : stmt("SELECT rr.*,rw.title,rw.cost,u.display_name AS childName FROM reward_requests rr JOIN rewards rw ON rw.id=rr.reward_id JOIN users u ON u.id=rr.child_id WHERE rr.family_id=? AND rr.child_id=? ORDER BY rr.created_at DESC LIMIT 20").all(actor.familyId,childId)) : [];
        const transactions = childId ? stmt('SELECT id,label,amount,created_at AS createdAt FROM transactions WHERE family_id=? AND child_id=? ORDER BY created_at DESC LIMIT 30').all(actor.familyId, childId) : [];
        return send(res, 200, { family: { id: actor.familyId, name: actor.familyName }, user: actor, selectedChildId: childId, children, tasks, series, requests, rewards, rewardRequests, transactions, balance: childId ? balance(actor.familyId, childId) : 0 });
      }
      if (req.method === 'POST' && path === '/api/tasks') {
        parent(); const childId = cleanString(body.childId, 80, 'Ребёнок'); childInFamily(childId);
        const title = cleanString(body.title, 100, 'Задача'); const detail = String(body.detail || '').trim().slice(0, 300);
        const points = Number(body.points); const proof = String(body.proofMode || 'OFF');
        if (!Number.isInteger(points) || points < 1 || points > 100) throw fail(400, 'INVALID_POINTS', 'Жетоны должны быть от 1 до 100');
        if (!['OFF','OPTIONAL','REQUIRED'].includes(proof)) throw fail(400, 'INVALID_PROOF_MODE', 'Неизвестный режим фото');
        const time = now();
        if (body.recurring) {
          const cadence = String(body.cadence || ''); if (!['DAILY','WEEKDAYS','WEEKLY'].includes(cadence)) throw fail(400, 'INVALID_CADENCE', 'Выберите расписание');
          const taskId = id(); stmt(`INSERT INTO task_series(id,family_id,child_id,created_by,title,detail,cadence,points,proof_mode,status,created_at,updated_at)
            VALUES(?,?,?,?,?,?,?,?,?,'OFFERED',?,?)`).run(taskId, actor.familyId, childId, actor.id, title, detail, cadence, points, proof, time, time);
          return send(res, 201, { id: taskId, status: 'OFFERED', recurring: true });
        }
        const taskId = id(); stmt(`INSERT INTO tasks(id,family_id,child_id,created_by,title,detail,points,proof_mode,status,due_date,created_at,updated_at)
          VALUES(?,?,?,?,?,?,?,?,'OFFERED',?,?,?)`).run(taskId, actor.familyId, childId, actor.id, title, detail, points, proof, body.dueDate || null, time, time);
        return send(res, 201, { id: taskId, status: 'OFFERED', recurring: false });
      }
      if (req.method === 'PATCH' && path.startsWith('/api/tasks/')) {
        const taskId = path.split('/')[3]; const task = stmt('SELECT * FROM tasks WHERE id=? AND family_id=?').get(taskId, actor.familyId);
        if (!task) throw fail(404, 'TASK_NOT_FOUND', 'Задача не найдена'); const action = body.action; const time = now();
        if (actor.role === 'child') {
          if (task.child_id !== actor.id) throw fail(403, 'TASK_FOR_OTHER_CHILD', 'Задача назначена другому ребёнку');
          if (action === 'accept' && task.status === 'OFFERED') stmt("UPDATE tasks SET status='ACTIVE',updated_at=? WHERE id=? AND status='OFFERED'").run(time, taskId);
          else if (action === 'decline' && task.status === 'OFFERED') stmt("UPDATE tasks SET status='DECLINED',updated_at=? WHERE id=? AND status='OFFERED'").run(time, taskId);
          else if (action === 'submit' && ['ACTIVE','RETURNED'].includes(task.status)) {
            const note = String(body.note || '').trim().slice(0, 300); let proofPath = null;
            if (body.photoData) {
              if (task.proof_mode === 'OFF') throw fail(400, 'PHOTO_NOT_ALLOWED', 'Для этой задачи фото отключено');
              const match = /^data:image\/(png|jpeg|webp);base64,([A-Za-z0-9+/=]+)$/.exec(body.photoData);
              if (!match) throw fail(400, 'INVALID_PHOTO', 'Не удалось прочитать это изображение');
              const bytes = Buffer.from(match[2], 'base64');
              if (bytes.length > 2 * 1024 * 1024) throw fail(413, 'PHOTO_TOO_LARGE', 'Фото должно быть до 2 МБ');
              const signatureOk = (match[1] === 'png' && bytes.subarray(0,4).equals(Buffer.from([137,80,78,71]))) ||
                (match[1] === 'jpeg' && bytes[0] === 255 && bytes[1] === 216) ||
                (match[1] === 'webp' && bytes.subarray(0,4).toString() === 'RIFF' && bytes.subarray(8,12).toString() === 'WEBP');
              if (!signatureOk) throw fail(400, 'INVALID_PHOTO', 'Формат файла не соответствует изображению');
              const filename = `${randomUUID()}.${match[1] === 'jpeg' ? 'jpg' : match[1]}`; proofPath = filename;
              await writeFile(join(UPLOAD_DIR, filename), bytes, { flag: 'wx' });
            }
            if (task.proof_mode === 'REQUIRED' && !proofPath) throw fail(400, 'PHOTO_REQUIRED', 'Приложите фото результата');
            const changed=stmt("UPDATE tasks SET status='SUBMITTED',proof_path=?,submission_note=?,review_note='',updated_at=? WHERE id=? AND status IN ('ACTIVE','RETURNED')").run(proofPath,note,time,taskId).changes;
            if(!changed){if(proofPath)await unlink(join(UPLOAD_DIR,proofPath)).catch(()=>{});throw fail(409,'TASK_ALREADY_UPDATED','Задача уже изменилась. Обновите список.');}
          } else throw fail(409, 'INVALID_TASK_TRANSITION', 'Задача уже изменилась. Обновите список.');
        } else {
          if (task.child_id !== (body.childId || task.child_id)) throw fail(403, 'TASK_FOR_OTHER_CHILD', 'Задача назначена другому ребёнку');
          if (action === 'approve' && task.status === 'SUBMITTED') transaction(() => {
            const changed = stmt("UPDATE tasks SET status='APPROVED',updated_at=? WHERE id=? AND status='SUBMITTED'").run(time, taskId).changes;
            if (!changed) throw fail(409, 'TASK_ALREADY_REVIEWED', 'Задачу уже проверили');
            stmt('INSERT INTO transactions(id,family_id,child_id,task_id,amount,kind,label,created_by,created_at) VALUES(?,?,?,?,?,\'TASK\',?,?,?)').run(id(), actor.familyId, task.child_id, taskId, task.points, task.title, actor.id, time);
          });
          else if (action === 'return' && task.status === 'SUBMITTED') {
            const oldProof=task.proof_path;
            stmt("UPDATE tasks SET status='RETURNED',review_note=?,proof_path=NULL,updated_at=? WHERE id=? AND status='SUBMITTED'").run(String(body.note || 'Проверь результат ещё раз').trim().slice(0,300), time, taskId);
            if(oldProof) await unlink(join(UPLOAD_DIR,oldProof)).catch(()=>{});
          }
          else throw fail(409, 'INVALID_TASK_TRANSITION', 'Задача уже изменилась. Обновите список.');
        }
        return send(res, 200, { ok: true });
      }
      if (req.method === 'PATCH' && path.startsWith('/api/task-series/')) {
        child(); const seriesId = path.split('/')[3]; const series = stmt('SELECT * FROM task_series WHERE id=? AND family_id=? AND child_id=?').get(seriesId, actor.familyId, actor.id);
        if (!series) throw fail(404, 'SERIES_NOT_FOUND', 'Привычка не найдена');
        if (body.action === 'accept' && series.status === 'OFFERED') stmt("UPDATE task_series SET status='ACTIVE',updated_at=? WHERE id=? AND status='OFFERED'").run(now(), seriesId);
        else if (body.action === 'pause' && series.status === 'ACTIVE') stmt("UPDATE task_series SET status='PAUSED',updated_at=? WHERE id=?").run(now(), seriesId);
        else if (body.action === 'resume' && series.status === 'PAUSED') stmt("UPDATE task_series SET status='ACTIVE',updated_at=? WHERE id=?").run(now(), seriesId);
        else if (body.action === 'decline' && series.status === 'OFFERED') stmt("UPDATE task_series SET status='DECLINED',updated_at=? WHERE id=?").run(now(), seriesId);
        else throw fail(409, 'INVALID_SERIES_TRANSITION', 'Привычка уже изменилась');
        return send(res, 200, { ok: true });
      }
      if (req.method === 'POST' && path === '/api/requests') {
        const title = cleanString(body.title, 100, 'Просьба'); const detail = String(body.detail || '').trim().slice(0,300); let recipientId;
        const openCount=stmt("SELECT COUNT(*) AS count FROM requests WHERE family_id=? AND author_id=? AND status IN ('OPEN','AGREED','DISCUSS')").get(actor.familyId,actor.id).count;
        if(openCount>=5) throw fail(429,'TOO_MANY_OPEN_REQUESTS','Сначала обсудите текущие просьбы');
        if (actor.role === 'child') recipientId = stmt("SELECT user_id FROM memberships WHERE family_id=? AND role='adult' ORDER BY created_at LIMIT 1").get(actor.familyId)?.user_id;
        else { parent(); recipientId = cleanString(body.childId, 80, 'Ребёнок'); childInFamily(recipientId); }
        if (!recipientId) throw fail(409, 'NO_FAMILY_ADULT', 'В семье пока нет взрослого аккаунта');
        const requestId = id(); stmt("INSERT INTO requests(id,family_id,author_id,recipient_id,title,detail,status,created_at,updated_at) VALUES(?,?,?,?,?,?,'OPEN',?,?)").run(requestId, actor.familyId, actor.id, recipientId, title, detail, now(), now()); return send(res, 201, { id: requestId });
      }
      if (req.method === 'PATCH' && path.startsWith('/api/requests/')) {
        const requestId = path.split('/')[3]; const item = stmt('SELECT * FROM requests WHERE id=? AND family_id=?').get(requestId, actor.familyId);
        if (!item) throw fail(404, 'REQUEST_NOT_FOUND', 'Просьба не найдена');
        const allowed = actor.id === item.recipient_id ? ['accept','discuss','decline'] : [];
        if(actor.id===item.author_id) allowed.push('cancel');
        if(actor.role==='adult'&&item.status==='AGREED') allowed.push('done');
        if (!allowed.includes(body.action)) throw fail(403, 'REQUEST_ACTION_DENIED', 'Нельзя изменить эту просьбу');
        const map = { accept:'AGREED', discuss:'DISCUSS', decline:'DECLINED', done:'DONE', cancel:'CANCELLED' };
        if (body.action === 'done' && item.status !== 'AGREED') throw fail(409, 'REQUEST_NOT_AGREED', 'Сначала договоритесь о просьбе');
        stmt('UPDATE requests SET status=?,updated_at=? WHERE id=?').run(map[body.action], now(), requestId); return send(res, 200, { ok: true });
      }
      if (req.method === 'POST' && path === '/api/rewards') {
        parent(); const title = cleanString(body.title, 80, 'Награда'); const description = String(body.description || '').trim().slice(0,200); const cost = Number(body.cost);
        if (!Number.isInteger(cost) || cost < 1 || cost > 10000) throw fail(400, 'INVALID_COST', 'Цена должна быть от 1 до 10000 жетонов');
        const rewardId = id(); stmt('INSERT INTO rewards(id,family_id,title,description,cost,created_at) VALUES(?,?,?,?,?,?)').run(rewardId, actor.familyId, title, description, cost, now()); return send(res, 201, { id: rewardId });
      }
      if (req.method === 'POST' && path === '/api/reward-requests') {
        child(); const rewardId = cleanString(body.rewardId, 80, 'Награда'); const reward = stmt('SELECT * FROM rewards WHERE id=? AND family_id=? AND enabled=1').get(rewardId, actor.familyId);
        if (!reward) throw fail(404, 'REWARD_NOT_FOUND', 'Награда недоступна');
        if (balance(actor.familyId, actor.id) < reward.cost) throw fail(409, 'NOT_ENOUGH_TOKENS', 'Пока не хватает жетонов');
        const requestId=id(); try { stmt("INSERT INTO reward_requests(id,family_id,child_id,reward_id,status,created_at,updated_at) VALUES(?,?,?,?,'OPEN',?,?)").run(requestId, actor.familyId, actor.id, rewardId, now(), now()); } catch (error) { if (String(error.message).includes('UNIQUE')) throw fail(409, 'REWARD_ALREADY_REQUESTED', 'Эта награда уже ждёт ответа'); throw error; }
        return send(res, 201, { id: requestId });
      }
      if (req.method === 'PATCH' && path.startsWith('/api/reward-requests/')) {
        parent(); const requestId = path.split('/')[3]; const item = stmt('SELECT rr.*,rw.cost,rw.title FROM reward_requests rr JOIN rewards rw ON rw.id=rr.reward_id WHERE rr.id=? AND rr.family_id=?').get(requestId, actor.familyId);
        if (!item) throw fail(404, 'REWARD_REQUEST_NOT_FOUND', 'Просьба о награде не найдена');
        if (body.action === 'discuss' && ['OPEN','NEEDS_TOKENS'].includes(item.status)) { stmt("UPDATE reward_requests SET status='DISCUSS',updated_at=? WHERE id=? AND status IN ('OPEN','NEEDS_TOKENS')").run(now(), requestId); return send(res, 200, { ok: true }); }
        if (body.action !== 'approve' || !['OPEN','DISCUSS','NEEDS_TOKENS'].includes(item.status)) throw fail(409, 'INVALID_REWARD_TRANSITION', 'Эту просьбу уже обработали');
        const result = transaction(() => {
          const currentBalance = balance(actor.familyId, item.child_id);
          if (currentBalance < item.cost) { stmt("UPDATE reward_requests SET status='NEEDS_TOKENS',updated_at=? WHERE id=? AND status IN ('OPEN','DISCUSS','NEEDS_TOKENS')").run(now(), requestId); return false; }
          const changed = stmt("UPDATE reward_requests SET status='APPROVED',updated_at=? WHERE id=? AND status IN ('OPEN','DISCUSS','NEEDS_TOKENS')").run(now(), requestId).changes;
          if (!changed) throw fail(409, 'REWARD_ALREADY_HANDLED', 'Просьбу уже обработали');
          stmt('INSERT INTO transactions(id,family_id,child_id,reward_request_id,amount,kind,label,created_by,created_at) VALUES(?,?,?,?,?,\'REWARD\',?,?,?)').run(id(), actor.familyId, item.child_id, requestId, -item.cost, item.title, actor.id, now()); return true;
        });
        return result ? send(res, 200, { ok: true }) : send(res, 409, { code:'NOT_ENOUGH_TOKENS', error:'Баланс изменился: жетонов больше не хватает' });
      }
      if (req.method === 'GET' && path === '/api/personal') {
        child(); const goals = stmt('SELECT g.*,COUNT(e.id) AS completed FROM personal_goals g LEFT JOIN personal_entries e ON e.goal_id=g.id WHERE g.owner_id=? AND g.active=1 GROUP BY g.id ORDER BY g.created_at').all(actor.id);
        const entries = stmt('SELECT goal_id AS goalId,entry_date AS entryDate FROM personal_entries WHERE owner_id=? ORDER BY entry_date DESC LIMIT 100').all(actor.id); return send(res, 200, { goals, entries });
      }
      if (req.method === 'POST' && path === '/api/personal/goals') {
        child(); const title = cleanString(body.title, 80, 'Цель'); const note = String(body.note || '').trim().slice(0,200); const goalId = id();
        stmt('INSERT INTO personal_goals(id,owner_id,title,note,created_at) VALUES(?,?,?,?,?)').run(goalId, actor.id, title, note, now()); return send(res, 201, { id:goalId });
      }
      if (req.method === 'POST' && path.startsWith('/api/personal/goals/') && path.endsWith('/complete')) {
        child(); const goalId=path.split('/')[4]; const goal=stmt('SELECT * FROM personal_goals WHERE id=? AND owner_id=? AND active=1').get(goalId,actor.id);
        if(!goal) throw fail(404,'GOAL_NOT_FOUND','Личная цель не найдена'); const date=localDate();
        try {stmt('INSERT INTO personal_entries(id,goal_id,owner_id,entry_date,created_at) VALUES(?,?,?,?,?)').run(id(),goalId,actor.id,date,now());} catch(error){if(String(error.message).includes('UNIQUE')) throw fail(409,'ALREADY_COMPLETED_TODAY','Сегодня уже отмечено'); throw error;}
        return send(res,201,{ok:true});
      }
      if (req.method === 'GET' && path.startsWith('/api/proofs/')) {
        const taskId=path.split('/')[3];const task=stmt('SELECT * FROM tasks WHERE id=? AND family_id=?').get(taskId,actor.familyId);
        if(!task || !task.proof_path) throw fail(404,'PROOF_NOT_FOUND','Фото не найдено');
        if(actor.role==='child' && task.child_id!==actor.id) throw fail(403,'PROOF_DENIED','Фото задачи недоступно');
        const file=resolve(UPLOAD_DIR,task.proof_path);if(!file.startsWith(`${UPLOAD_DIR}${sep}`) || !existsSync(file)) throw fail(404,'PROOF_NOT_FOUND','Фото не найдено');
        const type=extname(file)==='.png'?'image/png':extname(file)==='.webp'?'image/webp':'image/jpeg';res.writeHead(200,{'content-type':type,'cache-control':'private, max-age=120','x-content-type-options':'nosniff'});return res.end(await readFile(file));
      }
      throw fail(404, 'API_NOT_FOUND', 'Такого API-адреса нет');
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, { error: 'Method not allowed' });
    const dist = resolve(ROOT, 'dist'); const requested = path === '/' ? 'index.html' : decodeURIComponent(path.slice(1));
    const target = resolve(dist, requested);
    if (!target.startsWith(`${dist}${sep}`) && target !== join(dist, 'index.html')) throw fail(404, 'NOT_FOUND', 'Страница не найдена');
    let file = target; if (!existsSync(file)) file=join(dist,'index.html');
    const data=await readFile(file); const type=file.endsWith('.html')?'text/html; charset=utf-8':file.endsWith('.css')?'text/css; charset=utf-8':file.endsWith('.js')?'text/javascript; charset=utf-8':'application/octet-stream';
    res.writeHead(200,{'content-type':type,'x-content-type-options':'nosniff','content-security-policy':"default-src 'self' capacitor:; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self' https: http: capacitor:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",'referrer-policy':'no-referrer'});res.end(req.method==='HEAD'?undefined:data);
  } catch (error) {
    const status=error.status||500; if(status>=500) console.error(error);
    send(res,status,{code:error.code||'SERVER_ERROR',error:status===500?'Server error':error.message});
  }
}
const server=createServer((req,res)=>{handle(req,res).catch(error=>{console.error(error);if(!res.headersSent)send(res,500,{code:'SERVER_ERROR',error:'Server error'});else res.end();});});
server.listen(PORT,'0.0.0.0',()=>console.log(`Ugovorka API listening on :${PORT}; data ${DB_PATH}; family time zone ${FAMILY_ZONE}`));
process.on('SIGTERM',()=>{server.close(()=>{db.close();process.exit(0);});});
process.on('SIGINT',()=>{server.close(()=>{db.close();process.exit(0);});});
