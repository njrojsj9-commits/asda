import express from 'express';
import cookieParser from 'cookie-parser';
import crypto from 'crypto';
import pg from 'pg';

const app = express();
app.use(express.json());
app.use(cookieParser());

const { Pool } = pg;
const pool = new Pool({ connectionString: process.env.DATABASE_URL });

const REQUIRED_ENV = [
  'DISCORD_CLIENT_ID',
  'DISCORD_CLIENT_SECRET',
  'DISCORD_REDIRECT_URI',
  'DISCORD_GUILD_ID',
  'SESSION_SECRET',
  'DATABASE_URL',
];

function getMissingEnv() {
  return REQUIRED_ENV.filter((k) => !process.env[k] || !String(process.env[k]).trim());
}

// ترتيب الأولوية عند تعدد الرتب (يُعتمد أعلى مستوى مصرح به)
const LEVEL_PRIORITY = {
  OWNER: 6,
  CO_OWNER: 5,
  SUPERVISION: 4,
  UPPER_ADMIN: 3,
  MID_ADMIN: 2,
  LOWER_ADMIN: 1,
  MEMBER: 0,
};

function signSessionId(sid) {
  const sig = crypto
    .createHmac('sha256', process.env.SESSION_SECRET || 'dev-secret')
    .update(sid)
    .digest('hex');
  return `${sid}.${sig}`;
}

function verifySignedSession(cookieVal) {
  if (!cookieVal || !cookieVal.includes('.')) return null;
  const [sid, sig] = cookieVal.split('.');
  const expected = crypto
    .createHmac('sha256', process.env.SESSION_SECRET || 'dev-secret')
    .update(sid)
    .digest('hex');
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  return sid;
}

async function writeAuditLog({ actorName, actorDiscordId, actionType, targetData, resultStatus, logKind = 'ADMIN' }) {
  await pool.query(
    `INSERT INTO audit_logs (actor_name, actor_discord_id, action_type, target_data, result_status, log_kind)
     VALUES ($1, $2, $3, $4::jsonb, $5, $6)`,
    [actorName, actorDiscordId, actionType, JSON.stringify(targetData || {}), resultStatus, logKind]
  );
}

async function resolveEffectivePermissions(roleIds) {
  if (!Array.isArray(roleIds) || roleIds.length === 0) {
    return {
      level: 'MEMBER',
      canIssueWarnings: false,
      canCreateMemberServiceReport: false,
      canSubmitTx: false,
    };
  }
  const { rows } = await pool.query(
    `SELECT role_id, permission_level, can_issue_warnings, can_create_member_service_report, can_submit_tx
     FROM role_permissions WHERE role_id = ANY($1::text[])`,
    [roleIds]
  );

  let bestLevel = 'MEMBER';
  let canIssueWarnings = false;
  let canCreateMemberServiceReport = false;
  let canSubmitTx = false;

  for (const r of rows) {
    if ((LEVEL_PRIORITY[r.permission_level] ?? 0) > (LEVEL_PRIORITY[bestLevel] ?? 0)) {
      bestLevel = r.permission_level;
    }
    if (r.can_issue_warnings) canIssueWarnings = true;
    if (r.can_create_member_service_report) canCreateMemberServiceReport = true;
    if (r.can_submit_tx) canSubmitTx = true;
  }

  return { level: bestLevel, canIssueWarnings, canCreateMemberServiceReport, canSubmitTx };
}

// Middleware للتحقق من الجلسة المستقلة وجلب بيانات المستخدم الفعلية من الخادم
async function requireAuth(req, res, next) {
  try {
    const rawCookie = req.cookies?.rm_session;
    const sid = verifySignedSession(rawCookie);
    if (!sid) {
      return res.status(401).json({ ok: false, error: 'يلزم تسجيل الدخول عبر Discord أولاً.' });
    }

    const { rows } = await pool.query(
      `SELECT s.id AS session_id, s.expires_at, s.revoked_at, u.id AS user_id, u.discord_id, u.username, u.avatar_url, u.presence_status, u.points
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.id = $1`,
      [sid]
    );

    const session = rows[0];
    if (!session || session.revoked_at || new Date(session.expires_at) <= new Date()) {
      return res.status(401).json({ ok: false, error: 'انتهت الجلسة أو تم تسجيل الخروج.' });
    }

    req.auth = session;
    next();
  } catch (err) {
    res.status(500).json({ ok: false, error: 'تعذر التحقق من الجلسة في الخادم.', details: err.message });
  }
}

function requireLevels(...allowedLevels) {
  return async (req, res, next) => {
    const perms = req.perms;
    if (!perms || !allowedLevels.includes(perms.level)) {
      await writeAuditLog({
        actorName: req.auth.username,
        actorDiscordId: req.auth.discord_id,
        actionType: 'UNAUTHORIZED_ACCESS_ATTEMPT',
        targetData: { path: req.originalUrl, level: perms?.level || 'MEMBER' },
        resultStatus: 'DENIED',
        logKind: 'AUDIT',
      });
      return res.status(403).json({ ok: false, error: 'لا تملك الصلاحية للوصول إلى هذا القسم.' });
    }
    next();
  };
}

// 1. بدء مصادقة Discord OAuth2 (صلاحيات identify و guilds.members.read)
app.get('/api/auth/discord/login', (req, res) => {
  const missing = getMissingEnv();
  if (missing.length > 0) {
    return res.status(500).json({
      ok: false,
      error: 'إعدادات Discord OAuth2 غير مكتملة في الخادم.',
      missingEnv: missing,
    });
  }

  const state = crypto.randomBytes(16).toString('hex');
  res.cookie('rm_oauth_state', state, { httpOnly: true, sameSite: 'lax', maxAge: 10 * 60 * 1000 });

  const params = new URLSearchParams({
    client_id: process.env.DISCORD_CLIENT_ID,
    redirect_uri: process.env.DISCORD_REDIRECT_URI,
    response_type: 'code',
    scope: 'identify guilds.members.read',
    state,
  });

  res.redirect(`https://discord.com/oauth2/authorize?${params.toString()}`);
});

// 2. استقبال Callback من Discord وتبادل Code بأمان في الخادم + جلب Role IDs
app.get('/api/auth/discord/callback', async (req, res) => {
  const { code, state, error } = req.query;
  if (error) {
    return res.status(400).json({ ok: false, error: `تم رفض التفويض من Discord: ${error}` });
  }
  if (!code || !state || state !== req.cookies?.rm_oauth_state) {
    return res.status(400).json({ ok: false, error: 'فشل التحقق من حالة OAuth2 (State غير متطابق أو مفقود).' });
  }

  const missing = getMissingEnv();
  if (missing.length > 0) {
    return res.status(500).json({ ok: false, error: 'نقص في متغيرات البيئة على الخادم.', missingEnv: missing });
  }

  try {
    const tokenResp = await fetch('https://discord.com/api/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: process.env.DISCORD_CLIENT_ID,
        client_secret: process.env.DISCORD_CLIENT_SECRET,
        grant_type: 'authorization_code',
        code: String(code),
        redirect_uri: process.env.DISCORD_REDIRECT_URI,
      }),
    });

    if (!tokenResp.ok) {
      const errText = await tokenResp.text();
      return res.status(502).json({ ok: false, error: 'تعذر استبدال رمز OAuth2 مع Discord.', details: errText });
    }

    const tokenData = await tokenResp.json();
    const authHeader = { Authorization: `Bearer ${tokenData.access_token}` };

    const userResp = await fetch('https://discord.com/api/users/@me', { headers: authHeader });
    if (!userResp.ok) {
      return res.status(502).json({ ok: false, error: 'تعذر جلب بيانات الحساب من Discord.' });
    }
    const discordUser = await userResp.json();

    const memberResp = await fetch(
      `https://discord.com/api/users/@me/guilds/${process.env.DISCORD_GUILD_ID}/member`,
      { headers: authHeader }
    );
    if (!memberResp.ok) {
      return res.status(403).json({
        ok: false,
        error: 'تعذر التحقق من عضويتك أو رتبك داخل سيرفر Discord المحدد.',
      });
    }
    const memberData = await memberResp.json();
    const roleIds = Array.isArray(memberData.roles) ? memberData.roles : [];

    const avatarUrl = discordUser.avatar
      ? `https://cdn.discordapp.com/avatars/${discordUser.id}/${discordUser.avatar}.png`
      : null;

    const { rows: userRows } = await pool.query(
      `INSERT INTO users (discord_id, username, avatar_url, presence_status, last_login_at, updated_at)
       VALUES ($1, $2, $3, 'ONLINE', NOW(), NOW())
       ON CONFLICT (discord_id)
       DO UPDATE SET username = EXCLUDED.username, avatar_url = EXCLUDED.avatar_url,
                     presence_status = 'ONLINE', last_login_at = NOW(), updated_at = NOW()
       RETURNING id, discord_id, username`,
      [discordUser.id, discordUser.global_name || discordUser.username, avatarUrl]
    );

    const dbUser = userRows[0];
    const sid = crypto.randomBytes(32).toString('hex');
    const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);

    await pool.query(
      `INSERT INTO sessions (id, user_id, discord_id, expires_at) VALUES ($1, $2, $3, $4)`,
      [sid, dbUser.id, dbUser.discord_id, expiresAt]
    );

    await pool.query(`INSERT INTO attendance_logs (user_id, discord_id, status) VALUES ($1, $2, 'ACTIVE')`, [
      dbUser.id,
      dbUser.discord_id,
    ]);

    // تسجيل حدث الدخول في لوقات الدخول والخروج الخاصة بالـ Owner و Co-Owner
    await pool.query(
      `INSERT INTO auth_activity_logs (user_id, discord_id, username, event_type, status_after, details)
       VALUES ($1, $2, $3, 'LOGIN', 'ONLINE', $4::jsonb)`,
      [dbUser.id, dbUser.discord_id, dbUser.username, JSON.stringify({ roleIds })]
    );

    await writeAuditLog({
      actorName: dbUser.username,
      actorDiscordId: dbUser.discord_id,
      actionType: 'LOGIN',
      targetData: { roleIds },
      resultStatus: 'SUCCESS',
    });

    res.clearCookie('rm_oauth_state');
    res.cookie('rm_session', signSessionId(sid), {
      httpOnly: true,
      sameSite: 'lax',
      expires: expiresAt,
    });

    res.redirect('/');
  } catch (err) {
    res.status(500).json({ ok: false, error: 'حدث خطأ أثناء الاتصال بخدمة Discord.', details: err.message });
  }
});

// 3. تسجيل الخروج وتحديث الحالة وتسجيله في لوقات الدخول والخروج
app.post('/api/auth/logout', requireAuth, async (req, res) => {
  try {
    await pool.query(`UPDATE sessions SET revoked_at = NOW() WHERE id = $1`, [req.auth.session_id]);
    await pool.query(
      `UPDATE users SET presence_status = 'OFFLINE', last_logout_at = NOW(), updated_at = NOW() WHERE id = $1`,
      [req.auth.user_id]
    );
    await pool.query(
      `UPDATE attendance_logs SET check_out_at = NOW(), status = 'CLOSED'
       WHERE user_id = $1 AND check_out_at IS NULL`,
      [req.auth.user_id]
    );

    await pool.query(
      `INSERT INTO auth_activity_logs (user_id, discord_id, username, event_type, status_after)
       VALUES ($1, $2, $3, 'LOGOUT', 'OFFLINE')`,
      [req.auth.user_id, req.auth.discord_id, req.auth.username]
    );

    await writeAuditLog({
      actorName: req.auth.username,
      actorDiscordId: req.auth.discord_id,
      actionType: 'LOGOUT',
      targetData: {},
      resultStatus: 'SUCCESS',
    });

    res.clearCookie('rm_session');
    res.json({ ok: true, message: 'تم تسجيل الخروج وتحديث الحالة في قاعدة البيانات.' });
  } catch (err) {
    res.status(500).json({ ok: false, error: 'تعذر إتمام تسجيل الخروج.', details: err.message });
  }
});

// 4. لوقات الدخول والخروج لـ Owner و Co-Owner فقط (آخر من سجل دخول وآخر من سجل خروج)
app.get('/api/owner/auth-logs', requireAuth, async (req, res, next) => {
  // يُستدعى بعد تحميل صلاحيات العضو الفعالة
  next();
});

app.post('/api/session/sync-roles', requireAuth, async (req, res) => {
  const roleIds = Array.isArray(req.body?.roleIds) ? req.body.roleIds : [];
  const perms = await resolveEffectivePermissions(roleIds);
  res.json({
    ok: true,
    user: {
      discord_id: req.auth.discord_id,
      username: req.auth.username,
      avatar_url: req.auth.avatar_url,
      presence_status: req.auth.presence_status,
      points: req.auth.points,
    },
    permissions: perms,
  });
});

// مسار مخصص للـ Owner و Co-Owner فقط لمعرفة آخر من سجل دخول وآخر من سجل خروج
app.post('/api/owner/auth-logs', requireAuth, async (req, res) => {
  const roleIds = Array.isArray(req.body?.roleIds) ? req.body.roleIds : [];
  const perms = await resolveEffectivePermissions(roleIds);
  req.perms = perms;
  if (!['OWNER', 'CO_OWNER'].includes(perms.level)) {
    return res.status(403).json({ ok: false, error: 'هذا السجل متاح لـ Owner و Co-Owner فقط.' });
  }

  const lastLogin = await pool.query(
    `SELECT id, username, discord_id, event_type, status_after, created_at
     FROM auth_activity_logs WHERE event_type = 'LOGIN' ORDER BY created_at DESC LIMIT 1`
  );
  const lastLogout = await pool.query(
    `SELECT id, username, discord_id, event_type, status_after, created_at
     FROM auth_activity_logs WHERE event_type = 'LOGOUT' ORDER BY created_at DESC LIMIT 1`
  );
  const recentLogs = await pool.query(
    `SELECT id, username, discord_id, event_type, status_after, created_at
     FROM auth_activity_logs ORDER BY created_at DESC LIMIT 50`
  );

  res.json({
    ok: true,
    lastLogin: lastLogin.rows[0] || null,
    lastLogout: lastLogout.rows[0] || null,
    logs: recentLogs.rows,
  });
});

// إصدار باند مع اشتراط إرفاق دليل/فيديو إلزامي
app.post('/api/bans', requireAuth, async (req, res) => {
  const { roleIds = [], targetUsername, targetDiscordId, reason, evidenceUrl } = req.body || {};
  const perms = await resolveEffectivePermissions(roleIds);
  if (!['OWNER', 'CO_OWNER', 'SUPERVISION'].includes(perms.level)) {
    return res.status(403).json({ ok: false, error: 'لا تملك صلاحية الرقابة لإصدار باند.' });
  }
  if (!targetUsername || !targetDiscordId || !reason || !evidenceUrl) {
    return res.status(400).json({
      ok: false,
      error: 'إرفاق فيديو أو دليل إلزامي مع اسم العضو ومعرف Discord والسبب قبل اعتماد الباند.',
    });
  }

  const { rows } = await pool.query(
    `INSERT INTO bans (target_username, target_discord_id, reason, evidence_url, issued_by_username, issued_by_discord_id)
     VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
    [targetUsername, targetDiscordId, reason, evidenceUrl, req.auth.username, req.auth.discord_id]
  );

  await writeAuditLog({
    actorName: req.auth.username,
    actorDiscordId: req.auth.discord_id,
    actionType: 'BAN_ISSUED',
    targetData: { targetUsername, targetDiscordId, evidenceUrl },
    resultStatus: 'SUCCESS',
  });

  res.json({ ok: true, ban: rows[0] });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Respect Master backend running on port ${PORT}`));
