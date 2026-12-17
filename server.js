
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

app.set('trust proxy', 1);

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '20kb' }));

app.use('/api', rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 100,
  standardHeaders: 'draft-8',
  legacyHeaders: false
}));

app.use(session({
  store: new PgSession({
    pool,
    createTableIfMissing: true
  }),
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

// Не отдаём клиентам серверные файлы
app.use((req, res, next) => {
  const blockedFiles = [
    '/server.js',
    '/package.json',
    '/package-lock.json',
    '/.env'
  ];

  if (blockedFiles.includes(req.path)) {
    return res.sendStatus(404);
  }

  next();
});

app.use(express.static(__dirname, {
  dotfiles: 'deny',
  index: 'index.html'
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
  if (!user || !user.ban_reason) return false;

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
      return res.status(401).json({
        error: 'Не авторизован'
      });
    }

    const result = await pool.query(
      `SELECT id, username, display_name, bio, role, is_verified,
              ban_reason, banned_until
       FROM users
       WHERE id = $1`,
      [req.session.user.id]
    );

    const user = result.rows[0];

    if (!user) {
      req.session.destroy(() => {});
      res.clearCookie('connect.sid');

      return res.status(401).json({
        error: 'Аккаунт не найден'
      });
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

    res.status(500).json({
      error: 'Ошибка проверки аккаунта'
    });
  }
}

async function requireOwner(req, res, next) {
  await requireAuth(req, res, () => {
    if (req.session.user.role !== 'owner') {
      return res.status(403).json({
        error: 'Доступ только владельцу'
      });
    }

    next();
  });
}

async function requireStaff(req, res, next) {
  await requireAuth(req, res, () => {
    if (!['owner', 'admin'].includes(req.session.user.role)) {
      return res.status(403).json({
        error: 'Недостаточно прав'
      });
    }

    next();
  });
}

// TEAM CHAT ACCESS
// ВАЖНО: функция находится снаружи requireAuth

function requireTeam(req, res, next) {
  requireAuth(req, res, () => {
    if (!['owner', 'admin', 'helper'].includes(req.session.user.role)) {
      return res.status(403).json({
        error: 'Доступ только участникам команды'
      });
    }

    next();
  });
}

async function refreshSessionUser(req) {
  const result = await pool.query(
    `SELECT id, username, display_name, bio, role, is_verified
     FROM users
     WHERE id = $1`,
    [req.session.user.id]
  );

  if (result.rows[0]) {
    req.session.user = result.rows[0];
  }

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
     WHERE id = $1
       AND (user1_id = $2 OR user2_id = $2)`,
    [chatId, userId]
  );

  return result.rows[0];
}

async function isBlocked(userA, userB) {
  const result = await pool.query(
    `SELECT 1
     FROM user_blocks
     WHERE (blocker_id = $1 AND blocked_id = $2)
        OR (blocker_id = $2 AND blocked_id = $1)
     LIMIT 1`,
    [userA, userB]
  );

  return Boolean(result.rows[0]);
}

// REGISTER

app.post('/api/register', async (req, res) => {
  try {
    const username = String(req.body.username || '').trim();
    const password = String(req.body.password || '');

    if (!/^[a-zA-Z0-9_]{3,24}$/.test(username)) {
      return res.status(400).json({
        error: 'Логин: 3–24 символа, латиница, цифры и _'
      });
    }

    if (password.length < 8 || password.length > 72) {
      return res.status(400).json({
        error: 'Пароль должен содержать от 8 до 72 символов'
      });
    }

    const hash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO users (username, password_hash, display_name)
       VALUES ($1, $2, $1)
       RETURNING id, username, display_name, bio, role, is_verified`,
      [username, hash]
    );

    req.session.user = result.rows[0];

    res.status(201).json({
      message: 'Аккаунт создан!',
      user: req.session.user
    });
  } catch (error) {
    if (error.code === '23505') {
      return res.status(409).json({
        error: 'Логин уже занят'
      });
    }

    console.error(error);

    res.status(500).json({
      error: 'Ошибка сервера'
    });
  }
});

// LOGIN

app.post('/api/login', async (req, res) => {
  try {
    const username = String(req.body.username || '').trim();
    const password = String(req.body.password || '');

    const result = await pool.query(
      `SELECT id, username, display_name, bio, role,
              is_verified, password_hash, ban_reason, banned_until
       FROM users
       WHERE username = $1`,
      [username]
    );

    const user = result.rows[0];

    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({
        error: 'Неверный логин или пароль'
      });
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

    res.json({
      message: 'Вход выполнен!',
      user: req.session.user
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Ошибка сервера'
    });
  }
});

// LOGOUT

app.post('/api/logout', (req, res) => {
  req.session.destroy((error) => {
    if (error) {
      console.error(error);

      return res.status(500).json({
        error: 'Не удалось выйти из аккаунта'
      });
    }

    res.clearCookie('connect.sid');

    res.json({
      message: 'Вы вышли из аккаунта'
    });
  });
});

// CURRENT USER

app.get('/api/me', requireAuth, async (req, res) => {
  try {
    const user = await refreshSessionUser(req);

    if (!user) {
      return res.status(404).json({
        error: 'Пользователь не найден'
      });
    }

    res.json({ user });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Не удалось загрузить профиль'
    });
  }
});

// EDIT PROFILE

app.put('/api/profile', requireAuth, async (req, res) => {
  try {
    const displayName = String(req.body.displayName || '').trim();
    const bio = String(req.body.bio || '').trim();

    if (displayName.length < 1 || displayName.length > 40) {
      return res.status(400).json({
        error: 'Имя: от 1 до 40 символов'
      });
    }

    if (bio.length > 160) {
      return res.status(400).json({
        error: 'Описание: максимум 160 символов'
      });
    }

    const result = await pool.query(
      `UPDATE users
       SET display_name = $1, bio = $2
       WHERE id = $3
       RETURNING id, username, display_name, bio, role, is_verified`,
      [displayName, bio, req.session.user.id]
    );

    req.session.user = result.rows[0];

    res.json({
      message: 'Профиль обновлён!',
      user: result.rows[0]
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Не удалось обновить профиль'
    });
  }
});

// USERS LIST

app.get('/api/users', requireAuth, async (req, res) => {
  try {
    const search = String(req.query.search || '').trim();

    const result = await pool.query(
      `SELECT id, username, display_name, bio, role, is_verified
       FROM users
       WHERE id <> $1
         AND (username ILIKE $2 OR display_name ILIKE $2)
       ORDER BY display_name
       LIMIT 50`,
      [req.session.user.id, `%${search}%`]
    );

    res.json({ users: result.rows });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Не удалось загрузить пользователей'
    });
  }
});

// USER PROFILE

app.get('/api/users/:id', requireAuth, async (req, res) => {
  try {
    if (!/^\d+$/.test(req.params.id)) {
      return res.status(400).json({
        error: 'Некорректный ID'
      });
    }

    const result = await pool.query(
      `SELECT id, username, display_name, bio, role,
              is_verified, created_at
       FROM users
       WHERE id = $1`,
      [req.params.id]
    );

    if (!result.rows[0]) {
      return res.status(404).json({
        error: 'Пользователь не найден'
      });
    }

    res.json({ user: result.rows[0] });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Не удалось загрузить профиль'
    });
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
       END, display_name`
    );

    res.json({ team: result.rows });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Не удалось загрузить команду'
    });
  }
});

// TEAM CHAT — LOAD MESSAGES

app.get('/api/team/chat/messages', requireTeam, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT *
      FROM (
        SELECT
          m.id,
          m.content,
          m.created_at,
          m.sender_id,
          u.username AS sender_username,
          u.display_name AS sender_display_name,
          u.role AS sender_role,
          u.is_verified AS sender_is_verified
        FROM team_messages m
        JOIN users u ON u.id = m.sender_id
        ORDER BY m.created_at DESC, m.id DESC
        LIMIT 100
      ) recent
      ORDER BY created_at ASC, id ASC
    `);

    res.json({ messages: result.rows });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Не удалось загрузить чат команды'
    });
  }
});

// TEAM CHAT — SEND MESSAGE

app.post('/api/team/chat/messages', requireTeam, async (req, res) => {
  try {
    const content = String(req.body.content || '').trim();

    if (!content || content.length > 2000) {
      return res.status(400).json({
        error: 'Сообщение должно содержать от 1 до 2000 символов'
      });
    }

    const result = await pool.query(
      `INSERT INTO team_messages (sender_id, content)
       VALUES ($1, $2)
       RETURNING id, content, created_at, sender_id`,
      [req.session.user.id, content]
    );

    res.status(201).json({
      message: {
        ...result.rows[0],
        sender_username: req.session.user.username,
        sender_display_name: req.session.user.display_name,
        sender_role: req.session.user.role,
        sender_is_verified: req.session.user.is_verified
      }
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Не удалось отправить сообщение'
    });
  }
});

// CHANGE ROLE

app.put('/api/staff/:id/role', requireAuth, async (req, res) => {
  try {
    if (!/^\d+$/.test(req.params.id)) {
      return res.status(400).json({
        error: 'Некорректный ID'
      });
    }

    const actor = await refreshSessionUser(req);
    const targetId = req.params.id;
    const newRole = String(req.body.role || '');

    if (!['user', 'admin', 'helper'].includes(newRole)) {
      return res.status(400).json({
        error: 'Недопустимая роль'
      });
    }

    if (!['owner', 'admin'].includes(actor.role)) {
      return res.status(403).json({
        error: 'Недостаточно прав'
      });
    }

    const targetResult = await pool.query(
      `SELECT id, role FROM users WHERE id = $1`,
      [targetId]
    );

    const target = targetResult.rows[0];

    if (!target) {
      return res.status(404).json({
        error: 'Пользователь не найден'
      });
    }

    if (target.role === 'owner') {
      return res.status(403).json({
        error: 'Нельзя изменить роль владельца'
      });
    }

    if (
      actor.role === 'admin' &&
      (newRole !== 'helper' || target.role !== 'user')
    ) {
      return res.status(403).json({
        error: 'Администратор может назначать только помощников обычным пользователям'
      });
    }

    const result = await pool.query(
      `UPDATE users
       SET role = $1
       WHERE id = $2
       RETURNING id, username, display_name, role, is_verified`,
      [newRole, targetId]
    );

    await writeAdminLog(actor.id, targetId, 'role_changed', {
      newRole
    });

    res.json({
      message: 'Роль обновлена',
      user: result.rows[0]
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Не удалось изменить роль'
    });
  }
});

// VERIFY USER

app.put('/api/staff/:id/verification', requireOwner, async (req, res) => {
  try {
    if (
      !/^\d+$/.test(req.params.id) ||
      typeof req.body.verified !== 'boolean'
    ) {
      return res.status(400).json({
        error: 'Некорректные данные'
      });
    }

    const result = await pool.query(
      `UPDATE users
       SET is_verified = $1
       WHERE id = $2
       RETURNING id, username, display_name, role, is_verified`,
      [req.body.verified, req.params.id]
    );

    if (!result.rows[0]) {
      return res.status(404).json({
        error: 'Пользователь не найден'
      });
    }

    await writeAdminLog(
      req.session.user.id,
      req.params.id,
      req.body.verified ? 'verified' : 'unverified'
    );

    res.json({
      message: 'Статус верификации обновлён',
      user: result.rows[0]
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Не удалось изменить верификацию'
    });
  }
});

// BAN USER

app.post('/api/staff/:id/ban', requireStaff, async (req, res) => {
  try {
    const targetId = req.params.id;
    const duration = String(req.body.duration || '');
    const reason = String(req.body.reason || '').trim();

    const durations = {
      '1h': 60 * 60 * 1000,
      '6h': 6 * 60 * 60 * 1000,
      '1d': 24 * 60 * 60 * 1000,
      '3d': 3 * 24 * 60 * 60 * 1000,
      '7d': 7 * 24 * 60 * 60 * 1000,
      '30d': 30 * 24 * 60 * 60 * 1000,
      permanent: null
    };

    if (!/^\d+$/.test(targetId)) {
      return res.status(400).json({
        error: 'Некорректный ID'
      });
    }

    if (!Object.hasOwn(durations, duration)) {
      return res.status(400).json({
        error: 'Некорректный срок бана'
      });
    }

    if (!reason || reason.length > 300) {
      return res.status(400).json({
        error: 'Укажи причину от 1 до 300 символов'
      });
    }

    const actor = await refreshSessionUser(req);

    const targetResult = await pool.query(
      `SELECT id, role FROM users WHERE id = $1`,
      [targetId]
    );

    const target = targetResult.rows[0];

    if (!target) {
      return res.status(404).json({
        error: 'Пользователь не найден'
      });
    }

    if (target.role === 'owner') {
      return res.status(403).json({
        error: 'Нельзя заблокировать владельца'
      });
    }

    if (actor.role === 'admin' && target.role === 'admin') {
      return res.status(403).json({
        error: 'Администратор не может блокировать другого администратора'
      });
    }

    const bannedUntil = durations[duration] === null
      ? null
      : new Date(Date.now() + durations[duration]);

    await pool.query(
      `UPDATE users
       SET ban_reason = $1,
           banned_until = $2,
           banned_by = $3
       WHERE id = $4`,
      [reason, bannedUntil, actor.id, targetId]
    );

    await writeAdminLog(actor.id, targetId, 'user_banned', {
      duration,
      reason,
      bannedUntil
    });

    res.json({
      message: 'Аккаунт заблокирован',
      bannedUntil,
      reason
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Не удалось заблокировать аккаунт'
    });
  }
});

// BANNED USERS LIST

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
        (u.banned_until IS NULL) AS is_permanent,
        admin.username AS banned_by_username
      FROM users u
      LEFT JOIN users admin ON admin.id = u.banned_by
      WHERE u.ban_reason IS NOT NULL
        AND (
          u.banned_until IS NULL
          OR u.banned_until > NOW()
        )
      ORDER BY
        (u.banned_until IS NULL) DESC,
        u.banned_until DESC,
        u.id DESC
    `);

    res.json({
      bans: result.rows
    });
  } catch (error) {
    console.error('Ошибка загрузки списка банов:', error);

    res.status(500).json({
      error: 'Не удалось загрузить список заблокированных'
    });
  }
});

// UNBAN USER

app.delete('/api/staff/:id/ban', requireStaff, async (req, res) => {
  try {
    const targetId = req.params.id;

    if (!/^\d+$/.test(targetId)) {
      return res.status(400).json({
        error: 'Некорректный ID'
      });
    }

    const actor = await refreshSessionUser(req);

    const result = await pool.query(
      `UPDATE users
       SET ban_reason = NULL,
           banned_until = NULL,
           banned_by = NULL
       WHERE id = $1
       RETURNING id`,
      [targetId]
    );

    if (!result.rows[0]) {
      return res.status(404).json({
        error: 'Пользователь не найден'
      });
    }

    await writeAdminLog(actor.id, targetId, 'user_unbanned');

    res.json({
      message: 'Аккаунт разблокирован'
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Не удалось разблокировать аккаунт'
    });
  }
});

// BAN STATUS

app.get('/api/staff/:id/ban', requireStaff, async (req, res) => {
  try {
    if (!/^\d+$/.test(req.params.id)) {
      return res.status(400).json({
        error: 'Некорректный ID'
      });
    }

    const result = await pool.query(
      `SELECT id, username, ban_reason, banned_until,
              (ban_reason IS NOT NULL AND
               (banned_until IS NULL OR banned_until > NOW())) AS is_banned
       FROM users
       WHERE id = $1`,
      [req.params.id]
    );

    if (!result.rows[0]) {
      return res.status(404).json({
        error: 'Пользователь не найден'
      });
    }

    res.json({
      ban: result.rows[0]
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Не удалось получить статус бана'
    });
  }
});

// ADMIN LOGS

app.get('/api/staff/logs', requireOwner, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT l.id, l.action, l.details, l.created_at,
              a.username AS actor_username,
              t.username AS target_username
       FROM admin_logs l
       LEFT JOIN users a ON a.id = l.actor_id
       LEFT JOIN users t ON t.id = l.target_id
       ORDER BY l.created_at DESC
       LIMIT 100`
    );

    res.json({ logs: result.rows });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Не удалось загрузить журнал'
    });
  }
});

// BLOCK USER

app.post('/api/blocks/:id', requireAuth, async (req, res) => {
  try {
    const blockedId = req.params.id;
    const currentId = String(req.session.user.id);

    if (!/^\d+$/.test(blockedId) || blockedId === currentId) {
      return res.status(400).json({
        error: 'Некорректный пользователь'
      });
    }

    const user = await pool.query(
      `SELECT id FROM users WHERE id = $1`,
      [blockedId]
    );

    if (!user.rows[0]) {
      return res.status(404).json({
        error: 'Пользователь не найден'
      });
    }

    await pool.query(
      `INSERT INTO user_blocks (blocker_id, blocked_id)
       VALUES ($1, $2)
       ON CONFLICT DO NOTHING`,
      [currentId, blockedId]
    );

    res.json({
      message: 'Пользователь заблокирован'
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Не удалось заблокировать пользователя'
    });
  }
});

// UNBLOCK USER

app.delete('/api/blocks/:id', requireAuth, async (req, res) => {
  try {
    if (!/^\d+$/.test(req.params.id)) {
      return res.status(400).json({
        error: 'Некорректный ID'
      });
    }

    await pool.query(
      `DELETE FROM user_blocks
       WHERE blocker_id = $1 AND blocked_id = $2`,
      [req.session.user.id, req.params.id]
    );

    res.json({
      message: 'Блокировка снята'
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Не удалось снять блокировку'
    });
  }
});

// MY BLOCK LIST

app.get('/api/blocks', requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT u.id, u.username, u.display_name, b.created_at
       FROM user_blocks b
       JOIN users u ON u.id = b.blocked_id
       WHERE b.blocker_id = $1
       ORDER BY b.created_at DESC`,
      [req.session.user.id]
    );

    res.json({
      blocks: result.rows
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Не удалось загрузить блокировки'
    });
  }
});

// CREATE REPORT

app.post('/api/reports', requireAuth, async (req, res) => {
  try {
    const targetUserId = req.body.targetUserId
      ? String(req.body.targetUserId)
      : null;

    const messageId = req.body.messageId
      ? String(req.body.messageId)
      : null;

    const reason = String(req.body.reason || '').trim();
    const details = String(req.body.details || '').trim();

    if (!targetUserId && !messageId) {
      return res.status(400).json({
        error: 'Укажи пользователя или сообщение для жалобы'
      });
    }

    if (targetUserId && !/^\d+$/.test(targetUserId)) {
      return res.status(400).json({
        error: 'Некорректный ID пользователя'
      });
    }

    if (messageId && !/^\d+$/.test(messageId)) {
      return res.status(400).json({
        error: 'Некорректный ID сообщения'
      });
    }

    if (!reason || reason.length > 80 || details.length > 1000) {
      return res.status(400).json({
        error: 'Проверь причину и описание жалобы'
      });
    }

    if (targetUserId) {
      const target = await pool.query(
        `SELECT id FROM users WHERE id = $1`,
        [targetUserId]
      );

      if (!target.rows[0]) {
        return res.status(404).json({
          error: 'Пользователь не найден'
        });
      }

      if (targetUserId === String(req.session.user.id)) {
        return res.status(400).json({
          error: 'Нельзя пожаловаться на себя'
        });
      }
    }

    if (messageId) {
      const message = await pool.query(
        `SELECT m.id, m.sender_id
         FROM messages m
         JOIN conversations c ON c.id = m.conversation_id
         WHERE m.id = $1
           AND (c.user1_id = $2 OR c.user2_id = $2)`,
        [messageId, req.session.user.id]
      );

      if (!message.rows[0]) {
        return res.status(404).json({
          error: 'Сообщение не найдено'
        });
      }
    }

    const result = await pool.query(
      `INSERT INTO reports
       (reporter_id, target_user_id, message_id, reason, details)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, status, created_at`,
      [
        req.session.user.id,
        targetUserId,
        messageId,
        reason,
        details
      ]
    );

    res.status(201).json({
      message: 'Жалоба отправлена администрации',
      report: result.rows[0]
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Не удалось отправить жалобу'
    });
  }
});

// VIEW REPORTS

app.get('/api/staff/reports', requireStaff, async (req, res) => {
  try {
    const status = String(req.query.status || 'pending');
    const allowed = ['pending', 'reviewed', 'dismissed', 'all'];

    if (!allowed.includes(status)) {
      return res.status(400).json({
        error: 'Некорректный статус'
      });
    }

    const result = await pool.query(
      `SELECT r.id, r.reason, r.details, r.status, r.created_at,
              r.reviewed_at,
              reporter.username AS reporter_username,
              target.username AS target_username,
              r.message_id
       FROM reports r
       LEFT JOIN users reporter ON reporter.id = r.reporter_id
       LEFT JOIN users target ON target.id = r.target_user_id
       WHERE ($1 = 'all' OR r.status = $1)
       ORDER BY r.created_at DESC
       LIMIT 100`,
      [status]
    );

    res.json({
      reports: result.rows
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Не удалось загрузить жалобы'
    });
  }
});

// REVIEW REPORT

app.put('/api/staff/reports/:id', requireStaff, async (req, res) => {
  try {
    if (!/^\d+$/.test(req.params.id)) {
      return res.status(400).json({
        error: 'Некорректный ID жалобы'
      });
    }

    const status = String(req.body.status || '');

    if (!['reviewed', 'dismissed'].includes(status)) {
      return res.status(400).json({
        error: 'Некорректный статус'
      });
    }

    const result = await pool.query(
      `UPDATE reports
       SET status = $1,
           reviewed_by = $2,
           reviewed_at = NOW()
       WHERE id = $3 AND status = 'pending'
       RETURNING id, status, reviewed_at`,
      [status, req.session.user.id, req.params.id]
    );

    if (!result.rows[0]) {
      return res.status(404).json({
        error: 'Жалоба не найдена или уже рассмотрена'
      });
    }

    await writeAdminLog(
      req.session.user.id,
      null,
      'report_reviewed',
      {
        reportId: req.params.id,
        status
      }
    );

    res.json({
      message: 'Жалоба обработана',
      report: result.rows[0]
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Не удалось обработать жалобу'
    });
  }
});

// CREATE OR OPEN PRIVATE CHAT

app.post('/api/chats', requireAuth, async (req, res) => {
  try {
    const currentId = String(req.session.user.id);
    const targetId = String(req.body.userId || '');

    if (!/^\d+$/.test(targetId) || targetId === currentId) {
      return res.status(400).json({
        error: 'Некорректный пользователь'
      });
    }

    const target = await pool.query(
      `SELECT id FROM users WHERE id = $1`,
      [targetId]
    );

    if (!target.rows[0]) {
      return res.status(404).json({
        error: 'Пользователь не найден'
      });
    }

    if (await isBlocked(currentId, targetId)) {
      return res.status(403).json({
        error: 'Нельзя открыть чат: один из пользователей заблокировал другого'
      });
    }

    const firstId = BigInt(currentId) < BigInt(targetId)
      ? currentId
      : targetId;

    const secondId = BigInt(currentId) < BigInt(targetId)
      ? targetId
      : currentId;

    const result = await pool.query(
      `INSERT INTO conversations (user1_id, user2_id)
       VALUES ($1, $2)
       ON CONFLICT (user1_id, user2_id)
       DO UPDATE SET user1_id = EXCLUDED.user1_id
       RETURNING id`,
      [firstId, secondId]
    );

    res.status(201).json({
      chat: result.rows[0]
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Не удалось открыть чат'
    });
  }
});

// MY CHATS

app.get('/api/chats', requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT c.id, u.id AS user_id, u.username, u.display_name,
              u.bio, u.role, u.is_verified,
              m.content AS last_message,
              m.created_at AS last_message_at
       FROM conversations c
       JOIN users u ON u.id = CASE
         WHEN c.user1_id = $1 THEN c.user2_id
         ELSE c.user1_id
       END
       LEFT JOIN LATERAL (
         SELECT content, created_at
         FROM messages
         WHERE conversation_id = c.id
         ORDER BY created_at DESC, id DESC
         LIMIT 1
       ) m ON TRUE
       WHERE (c.user1_id = $1 OR c.user2_id = $1)
         AND NOT EXISTS (
           SELECT 1
           FROM user_blocks b
           WHERE (b.blocker_id = $1 AND b.blocked_id = u.id)
              OR (b.blocker_id = u.id AND b.blocked_id = $1)
         )
       ORDER BY m.created_at DESC NULLS LAST, c.created_at DESC`,
      [req.session.user.id]
    );

    res.json({
      chats: result.rows
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Не удалось загрузить чаты'
    });
  }
});

// CHAT MESSAGES

app.get('/api/chats/:id/messages', requireAuth, async (req, res) => {
  try {
    if (!/^\d+$/.test(req.params.id)) {
      return res.status(400).json({
        error: 'Некорректный ID чата'
      });
    }

    const chat = await getChatForUser(
      req.params.id,
      req.session.user.id
    );

    if (!chat) {
      return res.status(404).json({
        error: 'Чат не найден'
      });
    }

    const otherId = String(
      String(chat.user1_id) === String(req.session.user.id)
        ? chat.user2_id
        : chat.user1_id
    );

    if (await isBlocked(req.session.user.id, otherId)) {
      return res.status(403).json({
        error: 'Этот чат недоступен'
      });
    }

    await pool.query(
      `UPDATE messages
       SET delivered_at = NOW()
       WHERE conversation_id = $1
         AND sender_id <> $2
         AND delivered_at IS NULL`,
      [req.params.id, req.session.user.id]
    );

    const result = await pool.query(
      `SELECT m.id, m.content, m.created_at, m.sender_id,
              m.delivered_at, m.read_at, m.edited_at, m.deleted_at,
              u.username AS sender_username,
              u.display_name AS sender_display_name
       FROM messages m
       JOIN users u ON u.id = m.sender_id
       WHERE m.conversation_id = $1
       ORDER BY m.created_at ASC, m.id ASC
       LIMIT 100`,
      [req.params.id]
    );

    res.json({
      messages: result.rows
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Не удалось загрузить сообщения'
    });
  }
});

// MARK AS READ

app.post('/api/chats/:id/read', requireAuth, async (req, res) => {
  try {
    if (!/^\d+$/.test(req.params.id)) {
      return res.status(400).json({
        error: 'Некорректный ID чата'
      });
    }

    const chat = await getChatForUser(
      req.params.id,
      req.session.user.id
    );

    if (!chat) {
      return res.status(404).json({
        error: 'Чат не найден'
      });
    }

    await pool.query(
      `UPDATE messages
       SET delivered_at = COALESCE(delivered_at, NOW()),
           read_at = COALESCE(read_at, NOW())
       WHERE conversation_id = $1
         AND sender_id <> $2
         AND read_at IS NULL`,
      [req.params.id, req.session.user.id]
    );

    res.json({
      message: 'Сообщения прочитаны'
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Не удалось отметить сообщения'
    });
  }
});

// SEND MESSAGE

app.post('/api/chats/:id/messages', requireAuth, async (req, res) => {
  try {
    if (!/^\d+$/.test(req.params.id)) {
      return res.status(400).json({
        error: 'Некорректный ID чата'
      });
    }

    const content = String(req.body.content || '').trim();

    if (!content || content.length > 2000) {
      return res.status(400).json({
        error: 'Сообщение должно содержать от 1 до 2000 символов'
      });
    }

    const chat = await getChatForUser(
      req.params.id,
      req.session.user.id
    );

    if (!chat) {
      return res.status(404).json({
        error: 'Чат не найден'
      });
    }

    const otherId = String(
      String(chat.user1_id) === String(req.session.user.id)
        ? chat.user2_id
        : chat.user1_id
    );

    if (await isBlocked(req.session.user.id, otherId)) {
      return res.status(403).json({
        error: 'Отправка сообщений недоступна'
      });
    }

    const result = await pool.query(
      `INSERT INTO messages (conversation_id, sender_id, content)
       VALUES ($1, $2, $3)
       RETURNING id, content, created_at, sender_id,
                 delivered_at, read_at`,
      [req.params.id, req.session.user.id, content]
    );

    res.status(201).json({
      message: result.rows[0]
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: 'Не удалось отправить сообщение'
    });
  }
});

// EDIT MESSAGE

app.put(
  '/api/chats/:chatId/messages/:messageId',
  requireAuth,
  async (req, res) => {
    try {
      const { chatId, messageId } = req.params;

      if (!/^\d+$/.test(chatId) || !/^\d+$/.test(messageId)) {
        return res.status(400).json({
          error: 'Некорректный ID'
        });
      }

      const content = String(req.body.content || '').trim();

      if (!content || content.length > 2000) {
        return res.status(400).json({
          error: 'Сообщение должно содержать от 1 до 2000 символов'
        });
      }

      const chat = await getChatForUser(
        chatId,
        req.session.user.id
      );

      if (!chat) {
        return res.status(404).json({
          error: 'Чат не найден'
        });
      }

      const otherId = String(
        String(chat.user1_id) === String(req.session.user.id)
          ? chat.user2_id
          : chat.user1_id
      );

      if (await isBlocked(req.session.user.id, otherId)) {
        return res.status(403).json({
          error: 'Чат недоступен'
        });
      }

      const result = await pool.query(
        `UPDATE messages
         SET content = $1, edited_at = NOW()
         WHERE id = $2
           AND conversation_id = $3
           AND sender_id = $4
           AND deleted_at IS NULL
         RETURNING id, content, created_at, edited_at, sender_id`,
        [content, messageId, chatId, req.session.user.id]
      );

      if (!result.rows[0]) {
        return res.status(404).json({
          error: 'Сообщение не найдено или вы не можете его редактировать'
        });
      }

      res.json({
        message: 'Сообщение изменено',
        updatedMessage: result.rows[0]
      });
    } catch (error) {
      console.error(error);

      res.status(500).json({
        error: 'Не удалось изменить сообщение'
      });
    }
  }
);

// DELETE MESSAGE

app.delete(
  '/api/chats/:chatId/messages/:messageId',
  requireAuth,
  async (req, res) => {
    try {
      const { chatId, messageId } = req.params;

      if (!/^\d+$/.test(chatId) || !/^\d+$/.test(messageId)) {
        return res.status(400).json({
          error: 'Некорректный ID'
        });
      }

      const chat = await getChatForUser(
        chatId,
        req.session.user.id
      );

      if (!chat) {
        return res.status(404).json({
          error: 'Чат не найден'
        });
      }

      const result = await pool.query(
        `UPDATE messages
         SET deleted_at = NOW()
         WHERE id = $1
           AND conversation_id = $2
           AND sender_id = $3
           AND deleted_at IS NULL
         RETURNING id`,
        [messageId, chatId, req.session.user.id]
      );

      if (!result.rows[0]) {
        return res.status(404).json({
          error: 'Сообщение не найдено или уже удалено'
        });
      }

      res.json({
        message: 'Сообщение удалено'
      });
    } catch (error) {
      console.error(error);

      res.status(500).json({
        error: 'Не удалось удалить сообщение'
      });
    }
  }
);

// HEALTH CHECK

app.get('/api/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');

    res.json({
      status: 'NOVAGRAM online'
    });
  } catch (error) {
    console.error(error);

    res.status(503).json({
      status: 'Database unavailable'
    });
  }
});

// START SERVER

app.listen(PORT, () => {
  console.log(`NOVAGRAM started on port ${PORT}`);
});
