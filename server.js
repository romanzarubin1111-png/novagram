
import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import bcrypt from 'bcryptjs';
import session from 'express-session';
import connectPgSimple from 'connect-pg-simple';
import pg from 'pg';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const { Pool } = pg;
const PgSession = connectPgSimple(session);
const app = express();
const PORT = process.env.PORT || 3000;
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

if (!process.env.DATABASE_URL || !process.env.SESSION_SECRET) {
  throw new Error('DATABASE_URL and SESSION_SECRET are required');
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '20kb' }));
app.set('trust proxy', 1);

app.use('/api', rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 100
}));

app.use(session({
  store: new PgSession({ pool, createTableIfMissing: true }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    maxAge: 7 * 24 * 60 * 60 * 1000
  }
}));

app.use(express.static(__dirname, {
  dotfiles: 'deny'
}));

// DATABASE

await pool.query(`
  CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    username VARCHAR(24) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
  )
`);

await pool.query(`
  ALTER TABLE users ADD COLUMN IF NOT EXISTS display_name VARCHAR(40)
`);

await pool.query(`
  ALTER TABLE users ADD COLUMN IF NOT EXISTS bio VARCHAR(160) NOT NULL DEFAULT ''
`);

await pool.query(`
  ALTER TABLE users ADD COLUMN IF NOT EXISTS role VARCHAR(16) NOT NULL DEFAULT 'user'
`);

await pool.query(`
  ALTER TABLE users ADD COLUMN IF NOT EXISTS is_verified BOOLEAN NOT NULL DEFAULT FALSE
`);

await pool.query(`
  ALTER TABLE users ADD COLUMN IF NOT EXISTS banned_until TIMESTAMPTZ
`);

await pool.query(`
  ALTER TABLE users ADD COLUMN IF NOT EXISTS ban_reason VARCHAR(300)
`);

await pool.query(`
  ALTER TABLE users ADD COLUMN IF NOT EXISTS banned_by BIGINT REFERENCES users(id) ON DELETE SET NULL
`);

await pool.query(`
  UPDATE users SET display_name = username
  WHERE display_name IS NULL
`);

await pool.query(`
  CREATE TABLE IF NOT EXISTS conversations (
    id BIGSERIAL PRIMARY KEY,
    user1_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    user2_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    CHECK (user1_id < user2_id),
    UNIQUE(user1_id, user2_id)
  )
`);

await pool.query(`
  CREATE TABLE IF NOT EXISTS messages (
    id BIGSERIAL PRIMARY KEY,
    conversation_id BIGINT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    sender_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    content VARCHAR(2000) NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
  )
`);

await pool.query(`
  ALTER TABLE messages ADD COLUMN IF NOT EXISTS delivered_at TIMESTAMPTZ
`);

await pool.query(`
  ALTER TABLE messages ADD COLUMN IF NOT EXISTS read_at TIMESTAMPTZ
`);

await pool.query(`
  ALTER TABLE messages ADD COLUMN IF NOT EXISTS edited_at TIMESTAMPTZ
`);

await pool.query(`
  ALTER TABLE messages ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ
`);

await pool.query(`
  CREATE INDEX IF NOT EXISTS messages_conversation_idx
  ON messages(conversation_id, created_at)
`);
await pool.query(`
  CREATE TABLE IF NOT EXISTS message_hidden (
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    message_id BIGINT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    PRIMARY KEY (user_id, message_id)
  )
`);

await pool.query(`
  CREATE TABLE IF NOT EXISTS chat_hidden (
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    conversation_id BIGINT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    PRIMARY KEY (user_id, conversation_id)
  )
`);
// TEAM CHAT DATABASE

await pool.query(`
  CREATE TABLE IF NOT EXISTS team_messages (
    id BIGSERIAL PRIMARY KEY,
    sender_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    content VARCHAR(2000) NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
  )
`);

await pool.query(`
  CREATE INDEX IF NOT EXISTS team_messages_created_idx
  ON team_messages(created_at DESC, id DESC)
`);

// GROUPS DATABASE

await pool.query(`
  CREATE TABLE IF NOT EXISTS groups (
    id BIGSERIAL PRIMARY KEY,
    name VARCHAR(40) NOT NULL,
    owner_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ DEFAULT NOW()
  )
`);

await pool.query(`
  CREATE TABLE IF NOT EXISTS group_members (
    id BIGSERIAL PRIMARY KEY,
    group_id BIGINT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role VARCHAR(16) NOT NULL DEFAULT 'member',
    joined_at TIMESTAMPTZ DEFAULT NOW(),
    UNIQUE(group_id, user_id),
    CHECK (role IN ('owner', 'admin', 'member'))
  )
`);

await pool.query(`
  CREATE TABLE IF NOT EXISTS group_messages (
    id BIGSERIAL PRIMARY KEY,
    group_id BIGINT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    sender_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    content VARCHAR(2000) NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
  )
`);

await pool.query(`
  CREATE INDEX IF NOT EXISTS group_members_user_idx
  ON group_members(user_id, group_id)
`);

await pool.query(`
  CREATE INDEX IF NOT EXISTS group_messages_idx
  ON group_messages(group_id, created_at, id)
`);

// ADMIN LOGS

await pool.query(`
  CREATE TABLE IF NOT EXISTS admin_logs (
    id BIGSERIAL PRIMARY KEY,
    actor_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
    target_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
    action VARCHAR(40) NOT NULL,
    details JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ DEFAULT NOW()
  )
`);

// USER BLOCKS

await pool.query(`
  CREATE TABLE IF NOT EXISTS user_blocks (
    id BIGSERIAL PRIMARY KEY,
    blocker_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    blocked_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    CHECK (blocker_id <> blocked_id),
    UNIQUE (blocker_id, blocked_id)
  )
`);

// USER REPORTS

await pool.query(`
  CREATE TABLE IF NOT EXISTS reports (
    id BIGSERIAL PRIMARY KEY,
    reporter_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
    target_user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
    message_id BIGINT REFERENCES messages(id) ON DELETE SET NULL,
    reason VARCHAR(80) NOT NULL,
    details VARCHAR(1000) NOT NULL DEFAULT '',
    status VARCHAR(20) NOT NULL DEFAULT 'pending',
    reviewed_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    reviewed_at TIMESTAMPTZ
  )
`);

await pool.query(`
  CREATE INDEX IF NOT EXISTS reports_status_idx
  ON reports(status, created_at DESC)
`);

// INITIAL OWNER

await pool.query(`
  UPDATE users
  SET role = 'owner'
  WHERE id = (
    SELECT id FROM users
    ORDER BY created_at ASC, id ASC
    LIMIT 1
  )
  AND NOT EXISTS (
    SELECT 1 FROM users WHERE role = 'owner'
  )
`);

// BAN HELPERS

function isCurrentlyBanned(user) {
  if (!user.ban_reason) return false;

  return !user.banned_until ||
    new Date(user.banned_until).getTime() > Date.now();
}

async function getBanInfo(userId) {
  const result = await pool.query(
    `SELECT ban_reason, banned_until
     FROM users WHERE id = $1`,
    [userId]
  );

  return result.rows[0];
}

// AUTH HELPERS

async function requireAuth(req, res, next) {
  try {
    if (!req.session.user) {
      return res.status(401).json({ error: 'Не авторизован' });
    }

    const result = await pool.query(
      `SELECT id, username, display_name, bio, role, is_verified,
              ban_reason, banned_until
       FROM users WHERE id = $1`,
      [req.session.user.id]
    );

    const user = result.rows[0];

    if (!user) {
      req.session.destroy(() => {});
      return res.status(401).json({ error: 'Аккаунт не найден' });
    }

    if (isCurrentlyBanned(user)) {
      req.session.destroy(() => {});
      res.clearCookie('connect.sid');

      return res.status(403).json({
        error: 'Аккаунт заблокирован',
        reason: user.ban_reason,
        bannedUntil: user.banned_until
      });
    }

    req.session.user = {
      id: user.id,
      username: user.username,
      display_name: user.display_name,
      bio: user.bio,
      role: user.role,
      is_verified: user.is_verified
    };

    next();
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка проверки аккаунта' });
  }
}

// TEAM CHAT ACCESS

async function requireTeam(req, res, next) {
  await requireAuth(req, res, () => {
    if (!['owner', 'admin', 'helper'].includes(req.session.user.role)) {
      return res.status(403).json({
        error: 'Доступ только участникам команды'
      });
    }

    next();
  });
}

async function requireOwner(req, res, next) {
  await requireAuth(req, res, () => {
    if (req.session.user.role !== 'owner') {
      return res.status(403).json({ error: 'Доступ только владельцу' });
    }

    next();
  });
}

async function requireStaff(req, res, next) {
  await requireAuth(req, res, () => {
    if (!['owner', 'admin'].includes(req.session.user.role)) {
      return res.status(403).json({ error: 'Недостаточно прав' });
    }

    next();
  });
}

async function refreshSessionUser(req) {
  const result = await pool.query(
    `SELECT id, username, display_name, bio, role, is_verified
     FROM users WHERE id = $1`,
    [req.session.user.id]
  );

  if (result.rows[0]) req.session.user = result.rows[0];

  return result.rows[0];
}

async function writeAdminLog(actorId, targetId, action, details = {}) {
  await pool.query(
    `INSERT INTO admin_logs (actor_id, target_id, action, details)
     VALUES ($1, $2, $3, $4)`,
    [actorId, targetId, action, JSON.stringify(details)]
  );
}

async function getChatForUser(chatId, userId) {
  const result = await pool.query(
    `SELECT id, user1_id, user2_id
     FROM conversations
     WHERE id = $1 AND (user1_id = $2 OR user2_id = $2)`,
    [chatId, userId]
  );

  return result.rows[0];
}

async function isBlocked(userA, userB) {
  const result = await pool.query(
    `SELECT 1 FROM user_blocks
     WHERE (blocker_id = $1 AND blocked_id = $2)
        OR (blocker_id = $2 AND blocked_id = $1)
     LIMIT 1`,
    [userA, userB]
  );

  return Boolean(result.rows[0]);
}

async function getGroupMember(groupId, userId) {
  const result = await pool.query(
    `SELECT gm.group_id, gm.user_id, gm.role,
            g.owner_id, g.name
     FROM group_members gm
     JOIN groups g ON g.id = gm.group_id
     WHERE gm.group_id = $1 AND gm.user_id = $2`,
    [groupId, userId]
  );

  return result.rows[0];
}

function isGroupAdmin(member) {
  return member && ['owner', 'admin'].includes(member.role);
}

// AUTH ROUTES

app.post('/api/register', async (req, res) => {
  try {
    const username = String(req.body.username || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    if (!/^[a-z0-9_]{3,24}$/.test(username)) {
      return res.status(400).json({ error: 'Некорректный логин' });
    }

    if (password.length < 6 || password.length > 100) {
      return res.status(400).json({ error: 'Пароль должен содержать от 6 до 100 символов' });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO users (username, password_hash, display_name)
       VALUES ($1, $2, $1)
       RETURNING id, username, display_name, bio, role, is_verified`,
      [username, passwordHash]
    );

    req.session.user = result.rows[0];

    res.status(201).json({ user: result.rows[0] });
  } catch (error) {
    if (error.code === '23505') {
      return res.status(409).json({ error: 'Такой логин уже занят' });
    }

    console.error(error);
    res.status(500).json({ error: 'Ошибка регистрации' });
  }
});

app.post('/api/login', async (req, res) => {
  try {
    const username = String(req.body.username || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    const result = await pool.query(
      `SELECT id, username, display_name, bio, role, is_verified,
              password_hash, ban_reason, banned_until
       FROM users WHERE username = $1`,
      [username]
    );

    const user = result.rows[0];

    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: 'Неверный логин или пароль' });
    }

    if (isCurrentlyBanned(user)) {
      return res.status(403).json({
        error: 'Аккаунт заблокирован',
        reason: user.ban_reason,
        bannedUntil: user.banned_until
      });
    }

    req.session.user = {
      id: user.id,
      username: user.username,
      display_name: user.display_name,
      bio: user.bio,
      role: user.role,
      is_verified: user.is_verified
    };

    res.json({ user: req.session.user });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка входа' });
  }
});

app.post('/api/logout', (req, res) => {
  req.session.destroy(error => {
    if (error) {
      return res.status(500).json({ error: 'Не удалось выйти' });
    }

    res.clearCookie('connect.sid');
    res.json({ success: true });
  });
});

app.get('/api/me', requireAuth, async (req, res) => {
  res.json({ user: req.session.user });
});

// PROFILE

app.put('/api/profile', requireAuth, async (req, res) => {
  try {
    const displayName = String(req.body.display_name || '').trim();
    const bio = String(req.body.bio || '').trim();

    if (!displayName || displayName.length > 40) {
      return res.status(400).json({ error: 'Имя должно содержать от 1 до 40 символов' });
    }

    if (bio.length > 160) {
      return res.status(400).json({ error: 'Описание слишком длинное' });
    }

    const result = await pool.query(
      `UPDATE users
       SET display_name = $1, bio = $2
       WHERE id = $3
       RETURNING id, username, display_name, bio, role, is_verified`,
      [displayName, bio, req.session.user.id]
    );

    req.session.user = result.rows[0];

    res.json({ user: result.rows[0] });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка обновления профиля' });
  }
});

// USERS

app.get('/api/users', requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, username, display_name, bio, role, is_verified
       FROM users
       WHERE id <> $1
         AND (ban_reason IS NULL OR
              (banned_until IS NOT NULL AND banned_until <= NOW()))
       ORDER BY display_name ASC
       LIMIT 200`,
      [req.session.user.id]
    );

    res.json({ users: result.rows });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка загрузки пользователей' });
  }
});

app.get('/api/users/:id', requireAuth, async (req, res) => {
  try {
    const id = Number(req.params.id);

    if (!Number.isSafeInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'Некорректный ID' });
    }

    const result = await pool.query(
      `SELECT id, username, display_name, bio, role, is_verified
       FROM users WHERE id = $1`,
      [id]
    );

    if (!result.rows[0]) {
      return res.status(404).json({ error: 'Пользователь не найден' });
    }

    res.json({ user: result.rows[0] });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка загрузки профиля' });
  }
});

// TEAM

app.get('/api/team', requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, username, display_name, role, is_verified
       FROM users
       WHERE role IN ('owner', 'admin', 'helper')
       ORDER BY CASE role
         WHEN 'owner' THEN 1
         WHEN 'admin' THEN 2
         WHEN 'helper' THEN 3
         ELSE 4
       END, display_name ASC`
    );

    res.json({ team: result.rows });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка загрузки команды' });
  }
});

// TEAM CHAT

app.get('/api/team/chat/messages', requireTeam, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT tm.id, tm.sender_id, tm.content, tm.created_at,
              u.username AS sender_username,
              u.display_name AS sender_display_name,
              u.role AS sender_role,
              u.is_verified AS sender_is_verified
       FROM team_messages tm
       JOIN users u ON u.id = tm.sender_id
       ORDER BY tm.created_at DESC, tm.id DESC
       LIMIT 100`
    );

    res.json({ messages: result.rows.reverse() });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка загрузки чата команды' });
  }
});

app.post('/api/team/chat/messages', requireTeam, async (req, res) => {
  try {
    const content = String(req.body.content || '').trim();

    if (!content || content.length > 2000) {
      return res.status(400).json({ error: 'Сообщение должно содержать от 1 до 2000 символов' });
    }

    const result = await pool.query(
      `INSERT INTO team_messages (sender_id, content)
       VALUES ($1, $2)
       RETURNING id, sender_id, content, created_at`,
      [req.session.user.id, content]
    );

    const message = {
      ...result.rows[0],
      sender_username: req.session.user.username,
      sender_display_name: req.session.user.display_name,
      sender_role: req.session.user.role,
      sender_is_verified: req.session.user.is_verified
    };

    res.status(201).json({ message });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка отправки сообщения' });
  }
});

// CHANGE ROLE

app.put('/api/staff/:id/role', requireOwner, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const role = String(req.body.role || '');

    if (!Number.isSafeInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'Некорректный ID' });
    }

    if (!['user', 'admin', 'helper'].includes(role)) {
      return res.status(400).json({ error: 'Некорректная роль' });
    }

    if (id === Number(req.session.user.id)) {
      return res.status(400).json({ error: 'Нельзя изменить собственную роль' });
    }

    const result = await pool.query(
      `UPDATE users SET role = $1
       WHERE id = $2 AND role <> 'owner'
       RETURNING id, username, display_name, role, is_verified`,
      [role, id]
    );

    if (!result.rows[0]) {
      return res.status(404).json({ error: 'Пользователь не найден или является владельцем' });
    }

    await writeAdminLog(req.session.user.id, id, 'change_role', { role });

    res.json({ user: result.rows[0] });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка изменения роли' });
  }
});

// VERIFICATION

app.put('/api/staff/:id/verify', requireStaff, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const isVerified = Boolean(req.body.is_verified);

    if (!Number.isSafeInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'Некорректный ID' });
    }

    const result = await pool.query(
      `UPDATE users SET is_verified = $1
       WHERE id = $2
       RETURNING id, username, display_name, is_verified`,
      [isVerified, id]
    );

    if (!result.rows[0]) {
      return res.status(404).json({ error: 'Пользователь не найден' });
    }

    await writeAdminLog(req.session.user.id, id, 'verification', {
      is_verified: isVerified
    });

    res.json({ user: result.rows[0] });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка изменения галочки' });
  }
});

// BAN USER

app.post('/api/staff/:id/ban', requireStaff, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const reason = String(req.body.reason || 'Нарушение правил').trim().slice(0, 300);
    const duration = req.body.duration;

    if (!Number.isSafeInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'Некорректный ID' });
    }

    if (id === Number(req.session.user.id)) {
      return res.status(400).json({ error: 'Нельзя заблокировать себя' });
    }

    const target = await pool.query(
      `SELECT id, role FROM users WHERE id = $1`,
      [id]
    );

    if (!target.rows[0]) {
      return res.status(404).json({ error: 'Пользователь не найден' });
    }

    if (target.rows[0].role === 'owner') {
      return res.status(403).json({ error: 'Нельзя заблокировать владельца' });
    }

    if (req.session.user.role === 'admin' &&
        target.rows[0].role === 'admin') {
      return res.status(403).json({ error: 'Администратор не может заблокировать другого администратора' });
    }

    let bannedUntil = null;

    if (duration !== 'permanent') {
      const hours = Number(duration);

      if (!Number.isFinite(hours) || hours <= 0 || hours > 8760) {
        return res.status(400).json({ error: 'Некорректная длительность блокировки' });
      }

      bannedUntil = new Date(Date.now() + hours * 60 * 60 * 1000);
    }

    await pool.query(
      `UPDATE users
       SET ban_reason = $1, banned_until = $2, banned_by = $3
       WHERE id = $4`,
      [reason, bannedUntil, req.session.user.id, id]
    );

    await writeAdminLog(req.session.user.id, id, 'ban', {
      reason,
      duration,
      banned_until: bannedUntil
    });

    res.json({
      success: true,
      banned_until: bannedUntil,
      is_permanent: bannedUntil === null
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка блокировки пользователя' });
  }
});

// UNBAN USER

app.post('/api/staff/:id/unban', requireStaff, async (req, res) => {
  try {
    const id = Number(req.params.id);

    if (!Number.isSafeInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'Некорректный ID' });
    }

    const result = await pool.query(
      `UPDATE users
       SET ban_reason = NULL, banned_until = NULL, banned_by = NULL
       WHERE id = $1
       RETURNING id, username`,
      [id]
    );

    if (!result.rows[0]) {
      return res.status(404).json({ error: 'Пользователь не найден' });
    }

    await writeAdminLog(req.session.user.id, id, 'unban');

    res.json({ success: true });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка снятия блокировки' });
  }
});
// UNBAN USER — COMPATIBILITY ROUTE

app.delete('/api/staff/:id/ban', requireStaff, async (req, res) => {
  try {
    const id = Number(req.params.id);

    if (!Number.isSafeInteger(id) || id <= 0) {
      return res.status(400).json({
        error: 'Некорректный ID'
      });
    }

    const result = await pool.query(
      `UPDATE users
       SET ban_reason = NULL,
           banned_until = NULL,
           banned_by = NULL
       WHERE id = $1
       RETURNING id`,
      [id]
    );

    if (!result.rows[0]) {
      return res.status(404).json({
        error: 'Пользователь не найден'
      });
    }

    await writeAdminLog(
      req.session.user.id,
      id,
      'unban'
    );

    res.json({ success: true });
  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: 'Ошибка снятия блокировки'
    });
  }
});
// BANNED USERS

app.get('/api/staff/banned', requireStaff, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT u.id, u.username, u.display_name,
              u.ban_reason, u.banned_until, u.banned_by,
              b.username AS banned_by_username
       FROM users u
       LEFT JOIN users b ON b.id = u.banned_by
       WHERE u.ban_reason IS NOT NULL
         AND (u.banned_until IS NULL OR u.banned_until > NOW())
       ORDER BY u.banned_until ASC NULLS FIRST`
    );

    res.json({ users: result.rows });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка загрузки заблокированных' });
  }
});
// BANNED USERS — COMPATIBILITY ROUTE

app.get('/api/staff/bans', requireStaff, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        u.id,
        u.username,
        u.display_name,
        u.role,
        u.ban_reason,
        u.banned_until,
        u.banned_by,
        b.username AS banned_by_username,
        (u.banned_until IS NULL) AS is_permanent
      FROM users u
      LEFT JOIN users b ON b.id = u.banned_by
      WHERE u.ban_reason IS NOT NULL
        AND (
          u.banned_until IS NULL
          OR u.banned_until > NOW()
        )
      ORDER BY u.banned_until ASC NULLS FIRST
    `);

    res.json({
      bans: result.rows,
      users: result.rows
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: 'Ошибка загрузки заблокированных'
    });
  }
});
// BAN STATUS

app.get('/api/ban-status', requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT ban_reason, banned_until
       FROM users WHERE id = $1`,
      [req.session.user.id]
    );

    const ban = result.rows[0];

    res.json({
      is_banned: isCurrentlyBanned(ban),
      is_permanent: Boolean(ban.ban_reason && !ban.banned_until),
      reason: ban.ban_reason,
      banned_until: ban.banned_until
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка проверки блокировки' });
  }
});

// ADMIN LOGS

app.get('/api/staff/logs', requireStaff, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT l.id, l.action, l.details, l.created_at,
              a.username AS actor_username,
              t.username AS target_username
       FROM admin_logs l
       LEFT JOIN users a ON a.id = l.actor_id
       LEFT JOIN users t ON t.id = l.target_id
       ORDER BY l.created_at DESC, l.id DESC
       LIMIT 200`
    );

    res.json({ logs: result.rows });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка загрузки логов' });
  }
});

// BLOCK USER

app.post('/api/blocks/:id', requireAuth, async (req, res) => {
  try {
    const id = Number(req.params.id);

    if (!Number.isSafeInteger(id) || id <= 0 ||
        id === Number(req.session.user.id)) {
      return res.status(400).json({ error: 'Некорректный пользователь' });
    }

    const target = await pool.query(
      `SELECT id FROM users WHERE id = $1`,
      [id]
    );

    if (!target.rows[0]) {
      return res.status(404).json({ error: 'Пользователь не найден' });
    }

    await pool.query(
      `INSERT INTO user_blocks (blocker_id, blocked_id)
       VALUES ($1, $2)
       ON CONFLICT DO NOTHING`,
      [req.session.user.id, id]
    );

    res.json({ success: true });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка блокировки пользователя' });
  }
});

// UNBLOCK USER

app.delete('/api/blocks/:id', requireAuth, async (req, res) => {
  try {
    const id = Number(req.params.id);

    if (!Number.isSafeInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'Некорректный ID' });
    }

    await pool.query(
      `DELETE FROM user_blocks
       WHERE blocker_id = $1 AND blocked_id = $2`,
      [req.session.user.id, id]
    );

    res.json({ success: true });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка снятия блокировки' });
  }
});

// BLOCK LIST

app.get('/api/blocks', requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT u.id, u.username, u.display_name
       FROM user_blocks b
       JOIN users u ON u.id = b.blocked_id
       WHERE b.blocker_id = $1
       ORDER BY b.created_at DESC`,
      [req.session.user.id]
    );

    res.json({ users: result.rows });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка загрузки блокировок' });
  }
});

// REPORT USER

app.post('/api/reports', requireAuth, async (req, res) => {
  try {
    const targetId = Number(req.body.target_user_id);
    const reason = String(req.body.reason || '').trim().slice(0, 80);
    const details = String(req.body.details || '').trim().slice(0, 1000);

    if (!Number.isSafeInteger(targetId) || targetId <= 0 ||
        targetId === Number(req.session.user.id)) {
      return res.status(400).json({ error: 'Некорректный пользователь' });
    }

    if (!reason) {
      return res.status(400).json({ error: 'Укажи причину жалобы' });
    }

    const target = await pool.query(
      `SELECT id FROM users WHERE id = $1`,
      [targetId]
    );

    if (!target.rows[0]) {
      return res.status(404).json({ error: 'Пользователь не найден' });
    }

    const result = await pool.query(
      `INSERT INTO reports (reporter_id, target_user_id, reason, details)
       VALUES ($1, $2, $3, $4)
       RETURNING id, status, created_at`,
      [req.session.user.id, targetId, reason, details]
    );

    res.status(201).json({ report: result.rows[0] });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка отправки жалобы' });
  }
});

// REPORT LIST

app.get('/api/staff/reports', requireStaff, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT r.*,
              reporter.username AS reporter_username,
              target.username AS target_username,
              reviewer.username AS reviewer_username
       FROM reports r
       LEFT JOIN users reporter ON reporter.id = r.reporter_id
       LEFT JOIN users target ON target.id = r.target_user_id
       LEFT JOIN users reviewer ON reviewer.id = r.reviewed_by
       ORDER BY r.created_at DESC
       LIMIT 200`
    );

    res.json({ reports: result.rows });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка загрузки жалоб' });
  }
});

// REVIEW REPORT

app.put('/api/staff/reports/:id', requireStaff, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const status = String(req.body.status || '');

    if (!Number.isSafeInteger(id) || id <= 0 ||
        !['pending', 'reviewed', 'rejected'].includes(status)) {
      return res.status(400).json({ error: 'Некорректные данные' });
    }

    const result = await pool.query(
      `UPDATE reports
       SET status = $1, reviewed_by = $2, reviewed_at = NOW()
       WHERE id = $3
       RETURNING *`,
      [status, req.session.user.id, id]
    );

    if (!result.rows[0]) {
      return res.status(404).json({ error: 'Жалоба не найдена' });
    }

    res.json({ report: result.rows[0] });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка обработки жалобы' });
  }
});

// PRIVATE CHATS

app.get('/api/chats', requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT c.id,
              CASE WHEN c.user1_id = $1 THEN u2.id ELSE u1.id END AS user_id,
              CASE WHEN c.user1_id = $1 THEN u2.username ELSE u1.username END AS username,
              CASE WHEN c.user1_id = $1 THEN u2.display_name ELSE u1.display_name END AS display_name,
              (SELECT m.content FROM messages m
               WHERE m.conversation_id = c.id
               ORDER BY m.created_at DESC, m.id DESC LIMIT 1) AS last_message,
              (SELECT m.created_at FROM messages m
               WHERE m.conversation_id = c.id
               ORDER BY m.created_at DESC, m.id DESC LIMIT 1) AS last_message_at
       FROM conversations c
       JOIN users u1 ON u1.id = c.user1_id
       JOIN users u2 ON u2.id = c.user2_id
       WHERE c.user1_id = $1 OR c.user2_id = $1
       ORDER BY last_message_at DESC NULLS LAST`,
      [req.session.user.id]
    );

    res.json({ chats: result.rows });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка загрузки чатов' });
  }
});

// CREATE OR GET CHAT

app.post('/api/chats', requireAuth, async (req, res) => {
  try {
    const otherId = Number(req.body.user_id);

    if (!Number.isSafeInteger(otherId) || otherId <= 0 ||
        otherId === Number(req.session.user.id)) {
      return res.status(400).json({ error: 'Некорректный пользователь' });
    }

    const blocked = await isBlocked(req.session.user.id, otherId);

    if (blocked) {
      return res.status(403).json({ error: 'Нельзя создать чат с этим пользователем' });
    }

    const target = await pool.query(
      `SELECT id FROM users WHERE id = $1`,
      [otherId]
    );

    if (!target.rows[0]) {
      return res.status(404).json({ error: 'Пользователь не найден' });
    }

    const user1 = Math.min(Number(req.session.user.id), otherId);
    const user2 = Math.max(Number(req.session.user.id), otherId);

    const result = await pool.query(
      `INSERT INTO conversations (user1_id, user2_id)
       VALUES ($1, $2)
       ON CONFLICT (user1_id, user2_id)
       DO UPDATE SET user1_id = EXCLUDED.user1_id
       RETURNING id, user1_id, user2_id`,
      [user1, user2]
    );

    res.status(201).json({ chat: result.rows[0] });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка создания чата' });
  }
});

// CHAT MESSAGES

app.get('/api/chats/:id/messages', requireAuth, async (req, res) => {
  try {
    const chatId = Number(req.params.id);

    if (!Number.isSafeInteger(chatId) || chatId <= 0) {
      return res.status(400).json({ error: 'Некорректный ID чата' });
    }

    const chat = await getChatForUser(chatId, req.session.user.id);

    if (!chat) {
      return res.status(404).json({ error: 'Чат не найден' });
    }

    const otherId = Number(chat.user1_id) === Number(req.session.user.id)
      ? chat.user2_id
      : chat.user1_id;

    if (await isBlocked(req.session.user.id, otherId)) {
      return res.status(403).json({ error: 'Чат недоступен' });
    }

    await pool.query(
      `UPDATE messages
       SET delivered_at = COALESCE(delivered_at, NOW())
       WHERE conversation_id = $1
         AND sender_id <> $2`,
      [chatId, req.session.user.id]
    );

    const result = await pool.query(
      `SELECT m.id, m.conversation_id, m.sender_id, m.content,
              m.created_at, m.delivered_at, m.read_at,
              m.edited_at, m.deleted_at,
              u.username AS sender_username,
              u.display_name AS sender_display_name
       FROM messages m
       JOIN users u ON u.id = m.sender_id
       WHERE m.conversation_id = $1
       ORDER BY m.created_at ASC, m.id ASC
       LIMIT 300`,
      [chatId]
    );

    res.json({ messages: result.rows });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка загрузки сообщений' });
  }
});

// SEND MESSAGE

app.post('/api/chats/:id/messages', requireAuth, async (req, res) => {
  try {
    const chatId = Number(req.params.id);
    const content = String(req.body.content || '').trim();

    if (!Number.isSafeInteger(chatId) || chatId <= 0) {
      return res.status(400).json({ error: 'Некорректный ID чата' });
    }

    if (!content || content.length > 2000) {
      return res.status(400).json({ error: 'Сообщение должно содержать от 1 до 2000 символов' });
    }

    const chat = await getChatForUser(chatId, req.session.user.id);

    if (!chat) {
      return res.status(404).json({ error: 'Чат не найден' });
    }

    const otherId = Number(chat.user1_id) === Number(req.session.user.id)
      ? chat.user2_id
      : chat.user1_id;

    if (await isBlocked(req.session.user.id, otherId)) {
      return res.status(403).json({ error: 'Нельзя отправить сообщение этому пользователю' });
    }

    const result = await pool.query(
      `INSERT INTO messages (conversation_id, sender_id, content)
       VALUES ($1, $2, $3)
       RETURNING id, conversation_id, sender_id, content, created_at,
                 delivered_at, read_at, edited_at, deleted_at`,
      [chatId, req.session.user.id, content]
    );

    res.status(201).json({ message: result.rows[0] });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка отправки сообщения' });
  }
});

// READ MESSAGES

app.post('/api/chats/:id/read', requireAuth, async (req, res) => {
  try {
    const chatId = Number(req.params.id);

    if (!Number.isSafeInteger(chatId) || chatId <= 0) {
      return res.status(400).json({ error: 'Некорректный ID чата' });
    }

    const chat = await getChatForUser(chatId, req.session.user.id);

    if (!chat) {
      return res.status(404).json({ error: 'Чат не найден' });
    }

    await pool.query(
      `UPDATE messages
       SET read_at = COALESCE(read_at, NOW()),
           delivered_at = COALESCE(delivered_at, NOW())
       WHERE conversation_id = $1
         AND sender_id <> $2`,
      [chatId, req.session.user.id]
    );

    res.json({ success: true });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка отметки прочтения' });
  }
});

// EDIT MESSAGE

app.put('/api/messages/:id', requireAuth, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const content = String(req.body.content || '').trim();

    if (!Number.isSafeInteger(id) || id <= 0 ||
        !content || content.length > 2000) {
      return res.status(400).json({ error: 'Некорректные данные' });
    }

    const result = await pool.query(
      `UPDATE messages
       SET content = $1, edited_at = NOW()
       WHERE id = $2
         AND sender_id = $3
         AND deleted_at IS NULL
       RETURNING id, conversation_id, sender_id, content,
                 created_at, edited_at`,
      [content, id, req.session.user.id]
    );

    if (!result.rows[0]) {
      return res.status(404).json({ error: 'Сообщение не найдено' });
    }

    res.json({ message: result.rows[0] });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка редактирования сообщения' });
  }
});

// DELETE MESSAGE

app.delete('/api/messages/:id', requireAuth, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const userId = req.session.user.id;
    const scope = req.body.scope || 'everyone';

    if (!Number.isSafeInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'Некорректный ID сообщения' });
    }

    if (!['me', 'everyone'].includes(scope)) {
      return res.status(400).json({ error: 'Некорректный режим удаления' });
    }

    if (scope === 'me') {
      const result = await pool.query(
        `INSERT INTO message_hidden (user_id, message_id)
         SELECT $1, id
         FROM messages
         WHERE id = $2
         AND conversation_id IN (
           SELECT id FROM conversations
           WHERE user1_id = $1 OR user2_id = $1
         )
         ON CONFLICT DO NOTHING
         RETURNING message_id`,
        [userId, id]
      );

      if (!result.rows[0]) {
        return res.status(404).json({ error: 'Сообщение не найдено' });
      }

      return res.json({ success: true, scope: 'me' });
    }

    const result = await pool.query(
      `UPDATE messages
       SET content = 'Сообщение удалено',
           deleted_at = NOW()
       WHERE id = $1
       AND sender_id = $2
       AND deleted_at IS NULL
       RETURNING id`,
      [id, userId]
    );

    if (!result.rows[0]) {
      return res.status(404).json({ error: 'Сообщение не найдено или уже удалено' });
    }

    res.json({ success: true, scope: 'everyone' });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка удаления сообщения' });
  }
});

// GROUPS

// CREATE GROUP

app.post('/api/groups', requireAuth, async (req, res) => {
  const client = await pool.connect();

  try {
    const name = String(req.body.name || '').trim();

    if (!name || name.length > 40) {
      return res.status(400).json({
        error: 'Название группы должно содержать от 1 до 40 символов'
      });
    }

    await client.query('BEGIN');

    const groupResult = await client.query(
      `INSERT INTO groups (name, owner_id)
       VALUES ($1, $2)
       RETURNING id, name, owner_id, created_at`,
      [name, req.session.user.id]
    );

    const group = groupResult.rows[0];

    await client.query(
      `INSERT INTO group_members (group_id, user_id, role)
       VALUES ($1, $2, 'owner')`,
      [group.id, req.session.user.id]
    );

    await client.query('COMMIT');

    res.status(201).json({ group });
  } catch (error) {
    await client.query('ROLLBACK');
    console.error(error);
    res.status(500).json({ error: 'Ошибка создания группы' });
  } finally {
    client.release();
  }
});

// MY GROUPS

app.get('/api/groups', requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT g.id, g.name, g.owner_id, g.created_at,
              gm.role AS my_role,
              (SELECT COUNT(*) FROM group_members m
               WHERE m.group_id = g.id) AS member_count,
              (SELECT gm2.content FROM group_messages gm2
               WHERE gm2.group_id = g.id
               ORDER BY gm2.created_at DESC, gm2.id DESC
               LIMIT 1) AS last_message,
              (SELECT gm2.created_at FROM group_messages gm2
               WHERE gm2.group_id = g.id
               ORDER BY gm2.created_at DESC, gm2.id DESC
               LIMIT 1) AS last_message_at
       FROM groups g
       JOIN group_members gm ON gm.group_id = g.id
       WHERE gm.user_id = $1
       ORDER BY last_message_at DESC NULLS LAST, g.created_at DESC`,
      [req.session.user.id]
    );

    res.json({ groups: result.rows });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка загрузки групп' });
  }
});

// GROUP DETAILS

app.get('/api/groups/:id', requireAuth, async (req, res) => {
  try {
    const groupId = Number(req.params.id);

    if (!Number.isSafeInteger(groupId) || groupId <= 0) {
      return res.status(400).json({ error: 'Некорректный ID группы' });
    }

    const member = await getGroupMember(groupId, req.session.user.id);

    if (!member) {
      return res.status(403).json({ error: 'Нет доступа к группе' });
    }

    const membersResult = await pool.query(
      `SELECT u.id, u.username, u.display_name,
              u.is_verified, gm.role, gm.joined_at
       FROM group_members gm
       JOIN users u ON u.id = gm.user_id
       WHERE gm.group_id = $1
       ORDER BY CASE gm.role
         WHEN 'owner' THEN 1
         WHEN 'admin' THEN 2
         ELSE 3
       END, u.display_name ASC`,
      [groupId]
    );

    res.json({
      group: {
        id: member.group_id,
        name: member.name,
        owner_id: member.owner_id
      },
      my_role: member.role,
      members: membersResult.rows
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка загрузки группы' });
  }
});

// ADD MEMBER

app.post('/api/groups/:id/members', requireAuth, async (req, res) => {
  try {
    const groupId = Number(req.params.id);
    const userId = Number(req.body.user_id);

    if (!Number.isSafeInteger(groupId) || groupId <= 0 ||
        !Number.isSafeInteger(userId) || userId <= 0) {
      return res.status(400).json({ error: 'Некорректные ID' });
    }

    const member = await getGroupMember(groupId, req.session.user.id);

    if (!isGroupAdmin(member)) {
      return res.status(403).json({ error: 'Недостаточно прав' });
    }

    const target = await pool.query(
      `SELECT id FROM users
       WHERE id = $1
         AND (ban_reason IS NULL OR
              (banned_until IS NOT NULL AND banned_until <= NOW()))`,
      [userId]
    );

    if (!target.rows[0]) {
      return res.status(404).json({ error: 'Пользователь не найден или заблокирован' });
    }

    await pool.query(
      `INSERT INTO group_members (group_id, user_id, role)
       VALUES ($1, $2, 'member')
       ON CONFLICT (group_id, user_id) DO NOTHING`,
      [groupId, userId]
    );

    res.status(201).json({ success: true });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка добавления участника' });
  }
});

// REMOVE MEMBER OR LEAVE GROUP

app.delete('/api/groups/:id/members/:userId', requireAuth, async (req, res) => {
  try {
    const groupId = Number(req.params.id);
    const targetId = Number(req.params.userId);
    const currentUserId = Number(req.session.user.id);

    if (!Number.isSafeInteger(groupId) || groupId <= 0 ||
        !Number.isSafeInteger(targetId) || targetId <= 0) {
      return res.status(400).json({ error: 'Некорректные ID' });
    }

    const currentMember = await getGroupMember(groupId, currentUserId);
    const targetMember = await getGroupMember(groupId, targetId);

    if (!currentMember || !targetMember) {
      return res.status(404).json({ error: 'Участник не найден' });
    }

    const isLeaving = currentUserId === targetId;

    if (!isLeaving && !isGroupAdmin(currentMember)) {
      return res.status(403).json({ error: 'Недостаточно прав' });
    }

    if (targetMember.role === 'owner') {
      return res.status(403).json({
        error: 'Владелец не может выйти или быть удалён из группы'
      });
    }

    if (!isLeaving &&
        currentMember.role === 'admin' &&
        targetMember.role === 'admin') {
      return res.status(403).json({
        error: 'Администратор не может удалить другого администратора'
      });
    }

    await pool.query(
      `DELETE FROM group_members
       WHERE group_id = $1 AND user_id = $2`,
      [groupId, targetId]
    );

    res.json({ success: true });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка удаления участника' });
  }
});

// RENAME GROUP

app.put('/api/groups/:id', requireAuth, async (req, res) => {
  try {
    const groupId = Number(req.params.id);
    const name = String(req.body.name || '').trim();

    if (!Number.isSafeInteger(groupId) || groupId <= 0) {
      return res.status(400).json({ error: 'Некорректный ID группы' });
    }

    if (!name || name.length > 40) {
      return res.status(400).json({ error: 'Некорректное название группы' });
    }

    const member = await getGroupMember(groupId, req.session.user.id);

    if (!isGroupAdmin(member)) {
      return res.status(403).json({ error: 'Недостаточно прав' });
    }

    const result = await pool.query(
      `UPDATE groups SET name = $1
       WHERE id = $2
       RETURNING id, name, owner_id, created_at`,
      [name, groupId]
    );

    res.json({ group: result.rows[0] });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка переименования группы' });
  }
});

// DELETE GROUP

app.delete('/api/groups/:id', requireAuth, async (req, res) => {
  try {
    const groupId = Number(req.params.id);

    if (!Number.isSafeInteger(groupId) || groupId <= 0) {
      return res.status(400).json({ error: 'Некорректный ID группы' });
    }

    const member = await getGroupMember(groupId, req.session.user.id);

    if (!member || member.role !== 'owner') {
      return res.status(403).json({
        error: 'Удалить группу может только владелец'
      });
    }

    await pool.query(
      `DELETE FROM groups WHERE id = $1`,
      [groupId]
    );

    res.json({ success: true });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка удаления группы' });
  }
});

// GROUP MESSAGES

app.get('/api/groups/:id/messages', requireAuth, async (req, res) => {
  try {
    const groupId = Number(req.params.id);

    if (!Number.isSafeInteger(groupId) || groupId <= 0) {
      return res.status(400).json({ error: 'Некорректный ID группы' });
    }

    const member = await getGroupMember(groupId, req.session.user.id);

    if (!member) {
      return res.status(403).json({ error: 'Нет доступа к группе' });
    }

    const result = await pool.query(
      `SELECT gm.id, gm.group_id, gm.sender_id,
              gm.content, gm.created_at,
              u.username AS sender_username,
              u.display_name AS sender_display_name,
              u.role AS sender_account_role,
              u.is_verified AS sender_is_verified
       FROM group_messages gm
       JOIN users u ON u.id = gm.sender_id
       WHERE gm.group_id = $1
       ORDER BY gm.created_at ASC, gm.id ASC
       LIMIT 300`,
      [groupId]
    );

    res.json({ messages: result.rows });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка загрузки сообщений группы' });
  }
});

// SEND GROUP MESSAGE

app.post('/api/groups/:id/messages', requireAuth, async (req, res) => {
  try {
    const groupId = Number(req.params.id);
    const content = String(req.body.content || '').trim();

    if (!Number.isSafeInteger(groupId) || groupId <= 0) {
      return res.status(400).json({ error: 'Некорректный ID группы' });
    }

    if (!content || content.length > 2000) {
      return res.status(400).json({
        error: 'Сообщение должно содержать от 1 до 2000 символов'
      });
    }

    const member = await getGroupMember(groupId, req.session.user.id);

    if (!member) {
      return res.status(403).json({ error: 'Нет доступа к группе' });
    }

    const result = await pool.query(
      `INSERT INTO group_messages (group_id, sender_id, content)
       VALUES ($1, $2, $3)
       RETURNING id, group_id, sender_id, content, created_at`,
      [groupId, req.session.user.id, content]
    );

    res.status(201).json({
      message: {
        ...result.rows[0],
        sender_username: req.session.user.username,
        sender_display_name: req.session.user.display_name,
        sender_account_role: req.session.user.role,
        sender_is_verified: req.session.user.is_verified
      }
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка отправки сообщения группы' });
  }
});

// CHANGE GROUP MEMBER ROLE

app.put('/api/groups/:id/members/:userId/role', requireAuth, async (req, res) => {
  try {
    const groupId = Number(req.params.id);
    const targetId = Number(req.params.userId);
    const role = String(req.body.role || '');

    if (!Number.isSafeInteger(groupId) || groupId <= 0 ||
        !Number.isSafeInteger(targetId) || targetId <= 0 ||
        !['admin', 'member'].includes(role)) {
      return res.status(400).json({ error: 'Некорректные данные' });
    }

    const currentMember = await getGroupMember(groupId, req.session.user.id);
    const targetMember = await getGroupMember(groupId, targetId);

    if (!currentMember || currentMember.role !== 'owner') {
      return res.status(403).json({
        error: 'Только владелец может назначать администраторов'
      });
    }

    if (!targetMember || targetMember.role === 'owner') {
      return res.status(404).json({ error: 'Участник не найден' });
    }

    await pool.query(
      `UPDATE group_members
       SET role = $1
       WHERE group_id = $2 AND user_id = $3`,
      [role, groupId, targetId]
    );

    res.json({ success: true });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Ошибка изменения роли участника' });
  }
});

// HEALTH CHECK

app.get('/api/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({
      status: 'ok',
      service: 'NOVAGRAM',
      database: 'connected'
    });
  } catch (error) {
    console.error(error);
    res.status(503).json({
      status: 'error',
      database: 'disconnected'
    });
  }
});

// HOME

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

// SERVER START

app.listen(PORT, () => {
  console.log(`NOVAGRAM server running on port ${PORT}`);
});
