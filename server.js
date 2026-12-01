import express from 'express';
import cookieParser from 'cookie-parser';
import crypto from 'crypto';
import path from 'path';
import pg from 'pg';

const app = express();
app.set('trust proxy', 1);
app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.resolve('public')));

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

const LEVEL_PRIORITY = {
  OWNER: 7,
  CO_OWNER: 6,
  SUPERVISION: 5,
  UPPER_ADMIN: 4,
  MID_ADMIN: 3,
  LOWER_ADMIN: 2,
  BAN_ONLY: 1,
  MEMBER: 0,
};

function missingEnv() {
  return REQUIRED_ENV.filter((k) => !process.env[k] || !String(process.env[k]).trim());
}

function isSecureCookie() {
  return String(process.env.DISCORD_REDIRECT_URI || '').startsWith('https://');
}

function signValue(val) {
  const secret = process.env.SESSION_SECRET;
  const sig = crypto.createHmac('sha256', secret).update(val).digest('hex');
  return `${val}.${sig}`;
}

function verifySignedValue(raw) {
  if (!raw || !raw.includes('.')) return null;
  const idx = raw.lastIndexOf('.');
  const val = raw.slice(0, idx);
  const sig = raw.slice(idx + 1);
  const secret = process.env.SESSION_SECRET;
  if (!secret) return null;
  const expected = crypto.createHmac('sha256', secret).update(val).digest('hex');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  return val;
}

async function logAudit({ actorName, actorDiscordId, actionType, targetData, resultStatus, logKind = 'ADMIN' }) {
  await pool.query(
    `INSERT INTO audit_logs (actor_name, actor_discord_id, action_type, target_data, result_status, log_kind)
     VALUES ($1, $2, $3, $4::jsonb, $5, $6)`,
    [actorName, actorDiscordId, actionType, JSON.stringify(targetData || {}), resultStatus, logKind]
  );
}

async function notifyDiscordId(recipientDiscordId, category, message) {
  await pool.query(
    `INSERT INTO notifications (recipient_discord_id, category, message) VALUES ($1, $2, $3)`,
    [recipientDiscordId, category, message]
  );
}

async function awardPointsOnce({ userId, discordId, sourceKey, sourceLabel, pointsDelta, promotionNote = null }) {
  const { rows } = await pool.query(
    `INSERT INTO point_events (user_id, discord_id, source_key, source_label, points_delta, promotion_note)
     VALUES ($1, $2, $3, $4, $5, $6)
     ON CONFLICT (source_key) DO NOTHING
     RETURNING id`,
    [userId, discordId, sourceKey, sourceLabel, pointsDelta, promotionNote]
  );
  if (rows[0]) {
    await pool.query(`UPDATE users SET points = points + $1, updated_at = NOW() WHERE id = $2`, [pointsDelta, userId]);
  }
}

async function computePermissions(roleIds) {
  const roles = Array.isArray(roleIds) ? roleIds : [];
  if (!roles.length) {
    return {
      level: 'MEMBER',
      bansOnlyMode: false,
      canIssueBan: false,
      canViewSupervisionCases: false,
      canIssueWarnings: false,
      canCreateMemberServiceReport: false,
      canSubmitTx: false,
      isFounder: false,
    };
  }

  const { rows } = await pool.query(
    `SELECT role_id, permission_level, can_issue_warnings, can_create_member_service_report, can_submit_tx
     FROM role_permissions WHERE role_id = ANY($1::text[])`,
    [roles]
  );

  let bestLevel = 'MEMBER';
  let canIssueWarnings = false;
  let canCreateMemberServiceReport = false;
  let canSubmitTx = false;
  let hasBanOnly = false;
  let hasSupervision = false;

  for (const r of rows) {
    if ((LEVEL_PRIORITY[r.permission_level] ?? 0) > (LEVEL_PRIORITY[bestLevel] ?? 0)) {
      bestLevel = r.permission_level;
    }
    if (r.permission_level === 'BAN_ONLY') hasBanOnly = true;
    if (r.permission_level === 'SUPERVISION') hasSupervision = true;
    if (r.can_issue_warnings) canIssueWarnings = true;
    if (r.can_create_member_service_report) canCreateMemberServiceReport = true;
    if (r.can_submit_tx) canSubmitTx = true;
  }

  const isFounder = ['OWNER', 'CO_OWNER'].includes(bestLevel);
  const bansOnlyMode = hasBanOnly && bestLevel === 'BAN_ONLY';

  return {
    level: bestLevel,
    bansOnlyMode,
    canIssueBan: isFounder || bestLevel === 'SUPERVISION' || hasBanOnly,
    canViewSupervisionCases: isFounder || bestLevel === 'SUPERVISION' || hasSupervision,
    canIssueWarnings,
    canCreateMemberServiceReport,
    canSubmitTx,
    isFounder,
  };
}

async function requireAuth(req, res, next) {
  try {
    const sid = verifySignedValue(req.cookies?.rm_sid);
    const rolesRaw = verifySignedValue(req.cookies?.rm_roles);
    if (!sid || !rolesRaw) {
      return res.status(401).json({ ok: false, error: 'الجلسة غير صالحة أو يلزم تسجيل الدخول عبر Discord.' });
    }

    const { rows } = await pool.query(
      `SELECT s.id AS sid, s.expires_at, s.revoked_at, u.id AS user_id, u.discord_id, u.username,
              u.avatar_url, u.presence_status, u.points
       FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = $1`,
      [sid]
    );
    const s = rows[0];
    if (!s || s.revoked_at || new Date(s.expires_at) <= new Date()) {
      return res.status(401).json({ ok: false, error: 'انتهت الجلسة أو تم تسجيل الخروج.' });
    }

    const roleIds = JSON.parse(rolesRaw);
    req.auth = s;
    req.roleIds = roleIds;
    req.perms = await computePermissions(roleIds);
    next();
  } catch (err) {
    res.status(500).json({ ok: false, error: 'خطأ في التحقق من الجلسة.', details: err.message });
  }
}

app.get('/api/health', async (req, res) => {
  const missing = missingEnv();
  try {
    await pool.query('SELECT 1');
    res.json({ ok: true, db: 'connected', missingEnv: missing });
  } catch (e) {
    res.status(500).json({ ok: false, db: 'error', missingEnv: missing, error: e.message });
  }
});

// 1. تسجيل الدخول عبر Discord OAuth2
app.get('/api/auth/discord/login', (req, res) => {
  const missing = missingEnv();
  if (missing.length) {
    return res.status(500).json({ ok: false, error: 'متغيرات البيئة ناقصة في الخادم.', missingEnv: missing });
  }
  const state = crypto.randomBytes(16).toString('hex');
  res.cookie('rm_oauth_state', signValue(state), {
    httpOnly: true,
    sameSite: 'lax',
    secure: isSecureCookie(),
    maxAge: 10 * 60 * 1000,
  });

  const q = new URLSearchParams({
    client_id: process.env.DISCORD_CLIENT_ID,
    redirect_uri: process.env.DISCORD_REDIRECT_URI,
    response_type: 'code',
    scope: 'identify guilds.members.read',
    state,
  });
  res.redirect(`https://discord.com/oauth2/authorize?${q.toString()}`);
});

// 2. Callback مصادقة Discord
app.get('/api/auth/discord/callback', async (req, res) => {
  const missing = missingEnv();
  if (missing.length) {
    return res.status(500).json({ ok: false, error: 'متغيرات البيئة ناقصة في الخادم.', missingEnv: missing });
  }

  const expectedState = verifySignedValue(req.cookies?.rm_oauth_state);
  const { code, state, error } = req.query;
  if (error) return res.status(400).json({ ok: false, error: `رفض Discord: ${error}` });
  if (!code || !state || state !== expectedState) {
    return res.status(400).json({ ok: false, error: 'فشل التحقق الأمني من حالة OAuth2.' });
  }

  try {
    const tokenRes = await fetch('https://discord.com/api/oauth2/token', {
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
    if (!tokenRes.ok) {
      return res.status(502).json({ ok: false, error: 'تعذر تبادل الرمز مع Discord.', details: await tokenRes.text() });
    }
    const tokenData = await tokenRes.json();
    const headers = { Authorization: `Bearer ${tokenData.access_token}` };

    const userRes = await fetch('https://discord.com/api/users/@me', { headers });
    if (!userRes.ok) return res.status(502).json({ ok: false, error: 'تعذر جلب بيانات المستخدم من Discord.' });
    const dUser = await userRes.json();

    const memberRes = await fetch(
      `https://discord.com/api/users/@me/guilds/${process.env.DISCORD_GUILD_ID}/member`,
      { headers }
    );
    if (!memberRes.ok) {
      return res.status(403).json({ ok: false, error: 'تعذر التحقق من عضويتك في سيرفر Discord المعتمد.' });
    }
    const memberData = await memberRes.json();
    const roleIds = Array.isArray(memberData.roles) ? memberData.roles : [];

    const avatarUrl = dUser.avatar
      ? `https://cdn.discordapp.com/avatars/${dUser.id}/${dUser.avatar}.png`
      : null;
    const displayName = dUser.global_name || dUser.username;

    const { rows } = await pool.query(
      `INSERT INTO users (discord_id, username, avatar_url, presence_status, last_login_at, updated_at)
       VALUES ($1, $2, $3, 'ONLINE', NOW(), NOW())
       ON CONFLICT (discord_id)
       DO UPDATE SET username = EXCLUDED.username, avatar_url = EXCLUDED.avatar_url,
                     presence_status = 'ONLINE', last_login_at = NOW(), updated_at = NOW()
       RETURNING id, discord_id, username`,
      [dUser.id, displayName, avatarUrl]
    );
    const dbUser = rows[0];

    const sid = crypto.randomBytes(32).toString('hex');
    const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);

    await pool.query(`INSERT INTO sessions (id, user_id, discord_id, expires_at) VALUES ($1, $2, $3, $4)`, [
      sid,
      dbUser.id,
      dbUser.discord_id,
      expiresAt,
    ]);
    await pool.query(
      `INSERT INTO attendance_logs (user_id, discord_id, username, status) VALUES ($1, $2, $3, 'ACTIVE')`,
      [dbUser.id, dbUser.discord_id, dbUser.username]
    );
    await pool.query(
      `INSERT INTO auth_activity_logs (user_id, discord_id, username, event_type, status_after)
       VALUES ($1, $2, $3, 'LOGIN', 'ONLINE')`,
      [dbUser.id, dbUser.discord_id, dbUser.username]
    );
    await logAudit({
      actorName: dbUser.username,
      actorDiscordId: dbUser.discord_id,
      actionType: 'LOGIN',
      targetData: { roleIds },
      resultStatus: 'SUCCESS',
    });

    res.clearCookie('rm_oauth_state');
    res.cookie('rm_sid', signValue(sid), {
      httpOnly: true,
      sameSite: 'lax',
      secure: isSecureCookie(),
      expires: expiresAt,
    });
    res.cookie('rm_roles', signValue(JSON.stringify(roleIds)), {
      httpOnly: true,
      sameSite: 'lax',
      secure: isSecureCookie(),
      expires: expiresAt,
    });
    res.redirect('/');
  } catch (err) {
    res.status(500).json({ ok: false, error: 'حدث خطأ أثناء الاتصال بخادم Discord.', details: err.message });
  }
});

// 3. تسجيل الخروج
app.post('/api/auth/logout', requireAuth, async (req, res) => {
  try {
    await pool.query(`UPDATE sessions SET revoked_at = NOW() WHERE id = $1`, [req.auth.sid]);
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
    await logAudit({
      actorName: req.auth.username,
      actorDiscordId: req.auth.discord_id,
      actionType: 'LOGOUT',
      targetData: {},
      resultStatus: 'SUCCESS',
    });

    res.clearCookie('rm_sid');
    res.clearCookie('rm_roles');
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ ok: false, error: 'تعذر تسجيل الخروج.', details: err.message });
  }
});

// 4. بيانات المستخدم الحالي والإشعارات والنقاط
app.get('/api/me', requireAuth, async (req, res) => {
  const [notifs, pointHistory, attendance] = await Promise.all([
    pool.query(
      `SELECT id, category, message, is_read, created_at FROM notifications
       WHERE recipient_discord_id = $1 ORDER BY created_at DESC LIMIT 25`,
      [req.auth.discord_id]
    ),
    pool.query(
      `SELECT source_label, points_delta, promotion_note, created_at FROM point_events
       WHERE user_id = $1 ORDER BY created_at DESC LIMIT 30`,
      [req.auth.user_id]
    ),
    pool.query(
      `SELECT check_in_at, check_out_at, status FROM attendance_logs
       WHERE user_id = $1 ORDER BY check_in_at DESC LIMIT 15`,
      [req.auth.user_id]
    ),
  ]);

  res.json({
    ok: true,
    user: {
      discord_id: req.auth.discord_id,
      username: req.auth.username,
      avatar_url: req.auth.avatar_url,
      presence_status: req.auth.presence_status,
      points: req.auth.points,
    },
    permissions: req.perms,
    notifications: notifs.rows,
    pointHistory: pointHistory.rows,
    attendance: attendance.rows,
  });
});

// 5. سجل الدخول والخروج لـ Owner و Co-Owner فقط
app.get('/api/owner/auth-logs', requireAuth, async (req, res) => {
  if (!req.perms.isFounder) {
    await logAudit({
      actorName: req.auth.username,
      actorDiscordId: req.auth.discord_id,
      actionType: 'OWNER_AUTH_LOGS_DENIED',
      targetData: { level: req.perms.level },
      resultStatus: 'DENIED',
      logKind: 'AUDIT',
    });
    return res.status(403).json({ ok: false, error: 'هذا السجل متاح لـ Owner و Co-Owner فقط.' });
  }

  const [lastLogin, lastLogout, logs] = await Promise.all([
    pool.query(
      `SELECT username, discord_id, event_type, status_after, created_at
       FROM auth_activity_logs WHERE event_type = 'LOGIN' ORDER BY created_at DESC LIMIT 1`
    ),
    pool.query(
      `SELECT username, discord_id, event_type, status_after, created_at
       FROM auth_activity_logs WHERE event_type = 'LOGOUT' ORDER BY created_at DESC LIMIT 1`
    ),
    pool.query(
      `SELECT id, username, discord_id, event_type, status_after, created_at
       FROM auth_activity_logs ORDER BY created_at DESC LIMIT 80`
    ),
  ]);

  res.json({
    ok: true,
    lastLogin: lastLogin.rows[0] || null,
    lastLogout: lastLogout.rows[0] || null,
    logs: logs.rows,
  });
});

// 6. إدارة ربط الرتب يدوياً (للمؤسسين فقط)
app.get('/api/owner/roles', requireAuth, async (req, res) => {
  if (!req.perms.isFounder) return res.status(403).json({ ok: false, error: 'للمؤسسين فقط.' });
  const { rows } = await pool.query(`SELECT * FROM role_permissions ORDER BY updated_at DESC`);
  res.json({ ok: true, roles: rows });
});

app.post('/api/owner/roles', requireAuth, async (req, res) => {
  if (!req.perms.isFounder) return res.status(403).json({ ok: false, error: 'للمؤسسين فقط.' });
  const {
    roleId,
    roleLabel,
    permissionLevel,
    canIssueWarnings = false,
    canCreateMemberServiceReport = false,
    canSubmitTx = false,
  } = req.body || {};
  if (!roleId || !roleLabel || !permissionLevel) {
    return res.status(400).json({ ok: false, error: 'أدخل Role ID واسم الرتبة ومستوى الصلاحية.' });
  }

  const { rows } = await pool.query(
    `INSERT INTO role_permissions (
      role_id, role_label, permission_level, can_issue_warnings,
      can_create_member_service_report, can_submit_tx, updated_by_discord_id, updated_at
    ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
    ON CONFLICT (role_id) DO UPDATE SET
      role_label = EXCLUDED.role_label,
      permission_level = EXCLUDED.permission_level,
      can_issue_warnings = EXCLUDED.can_issue_warnings,
      can_create_member_service_report = EXCLUDED.can_create_member_service_report,
      can_submit_tx = EXCLUDED.can_submit_tx,
      updated_by_discord_id = EXCLUDED.updated_by_discord_id,
      updated_at = NOW()
    RETURNING *`,
    [
      roleId,
      roleLabel,
      permissionLevel,
      Boolean(canIssueWarnings),
      Boolean(canCreateMemberServiceReport),
      Boolean(canSubmitTx),
      req.auth.discord_id,
    ]
  );

  await logAudit({
    actorName: req.auth.username,
    actorDiscordId: req.auth.discord_id,
    actionType: 'ROLE_PERMISSION_UPDATED',
    targetData: { roleId, permissionLevel },
    resultStatus: 'SUCCESS',
    logKind: 'AUDIT',
  });

  res.json({ ok: true, role: rows[0] });
});

// 7. الباندات (إرفاق فيديو أو دليل إلزامي)
app.get('/api/bans', requireAuth, async (req, res) => {
  if (!req.perms.canIssueBan && !req.perms.canViewSupervisionCases) {
    return res.status(403).json({ ok: false, error: 'غير مصرح لك بعرض الباندات.' });
  }
  const { rows } = await pool.query(`SELECT * FROM bans ORDER BY created_at DESC LIMIT 100`);
  res.json({ ok: true, bans: rows });
});

app.post('/api/bans', requireAuth, async (req, res) => {
  if (!req.perms.canIssueBan) {
    return res.status(403).json({ ok: false, error: 'لا تملك صلاحية إصدار الباند.' });
  }
  const { targetUsername, targetDiscordId, reason, evidenceUrl } = req.body || {};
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

  await awardPointsOnce({
    userId: req.auth.user_id,
    discordId: req.auth.discord_id,
    sourceKey: `BAN_${rows[0].id}`,
    sourceLabel: 'اعتماد باند موثق',
    pointsDelta: 5,
  });

  await logAudit({
    actorName: req.auth.username,
    actorDiscordId: req.auth.discord_id,
    actionType: 'BAN_ISSUED',
    targetData: { targetUsername, targetDiscordId, evidenceUrl },
    resultStatus: 'SUCCESS',
  });

  res.json({ ok: true, ban: rows[0] });
});

// 8. تقارير وحالات الرقابة + تقارير خدمة عضو
app.get('/api/reports', requireAuth, async (req, res) => {
  if (req.perms.bansOnlyMode) return res.status(403).json({ ok: false, error: 'غير مصرح.' });
  if (req.perms.isFounder || req.perms.canViewSupervisionCases) {
    const { rows } = await pool.query(`SELECT * FROM reports ORDER BY created_at DESC LIMIT 100`);
    return res.json({ ok: true, reports: rows });
  }
  const { rows } = await pool.query(
    `SELECT * FROM reports WHERE author_user_id = $1 ORDER BY created_at DESC LIMIT 50`,
    [req.auth.user_id]
  );
  res.json({ ok: true, reports: rows });
});

app.post('/api/reports', requireAuth, async (req, res) => {
  const { category = 'SUPERVISION', reportType, details } = req.body || {};
  if (!reportType || !details) {
    return res.status(400).json({ ok: false, error: 'يرجى تعبئة نوع التقرير والتفاصيل.' });
  }

  if (category === 'SUPERVISION' && !req.perms.canViewSupervisionCases) {
    return res.status(403).json({ ok: false, error: 'تقارير الرقابة متاحة للرقابة والملاك فقط.' });
  }
  if (category === 'MEMBER_SERVICE' && !req.perms.canCreateMemberServiceReport) {
    return res.status(403).json({ ok: false, error: 'تقارير خدمة عضو متاحة لرتبة خدمة عضو المخولة فقط.' });
  }

  const { rows } = await pool.query(
    `INSERT INTO reports (author_user_id, author_discord_id, author_username, category, report_type, details)
     VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
    [req.auth.user_id, req.auth.discord_id, req.auth.username, category, reportType, details]
  );

  await logAudit({
    actorName: req.auth.username,
    actorDiscordId: req.auth.discord_id,
    actionType: 'REPORT_CREATED',
    targetData: { category, reportType },
    resultStatus: 'SUCCESS',
  });

  res.json({ ok: true, report: rows[0] });
});

// 9. طلبات TX
app.post('/api/tx', requireAuth, async (req, res) => {
  if (!req.perms.canSubmitTx && !req.perms.isFounder) {
    return res.status(403).json({ ok: false, error: 'غير مصرح لك بتقديم طلب TX.' });
  }
  const { payload } = req.body || {};
  if (!payload) return res.status(400).json({ ok: false, error: 'يرجى كتابة تفاصيل طلب TX.' });

  const { rows } = await pool.query(
    `INSERT INTO tx_requests (requester_user_id, requester_discord_id, requester_username, payload)
     VALUES ($1, $2, $3, $4) RETURNING *`,
    [req.auth.user_id, req.auth.discord_id, req.auth.username, payload]
  );

  await logAudit({
    actorName: req.auth.username,
    actorDiscordId: req.auth.discord_id,
    actionType: 'TX_REQUEST_SUBMITTED',
    targetData: { requestId: rows[0].id },
    resultStatus: 'SUCCESS',
  });

  res.json({ ok: true, submitted: true });
});

app.get('/api/tx', requireAuth, async (req, res) => {
  if (!req.perms.isFounder) {
    return res.status(403).json({ ok: false, error: 'قائمة طلبات TX مخفية وتُعرض للمؤسسين فقط.' });
  }
  const { rows } = await pool.query(`SELECT * FROM tx_requests ORDER BY created_at DESC LIMIT 100`);
  res.json({ ok: true, requests: rows });
});

app.post('/api/tx/:id/decision', requireAuth, async (req, res) => {
  if (!req.perms.isFounder) {
    return res.status(403).json({ ok: false, error: 'قبول أو رفض الطلبات للمؤسسين فقط.' });
  }
  const { decision } = req.body || {};
  if (!['APPROVED', 'REJECTED'].includes(decision)) {
    return res.status(400).json({ ok: false, error: 'قرار غير صالح.' });
  }
  const { rows } = await pool.query(
    `UPDATE tx_requests SET status = $1, reviewed_by_discord_id = $2, reviewed_at = NOW()
     WHERE id = $3 RETURNING *`,
    [decision, req.auth.discord_id, req.params.id]
  );
  if (!rows[0]) return res.status(404).json({ ok: false, error: 'الطلب غير موجود.' });

  await notifyDiscordId(
    rows[0].requester_discord_id,
    'TX_DECISION',
    `تم ${decision === 'APPROVED' ? 'قبول' : 'رفض'} طلب TX الخاص بك.`
  );
  await logAudit({
    actorName: req.auth.username,
    actorDiscordId: req.auth.discord_id,
    actionType: `TX_${decision}`,
    targetData: { requestId: rows[0].id },
    resultStatus: 'SUCCESS',
  });

  res.json({ ok: true, request: rows[0] });
});

// 10. الإنذارات (للرتب المخولة فقط)
app.get('/api/warnings', requireAuth, async (req, res) => {
  if (!req.perms.canIssueWarnings && !req.perms.isFounder) {
    return res.status(403).json({ ok: false, error: 'غير مصرح لك بالوصول لقسم الإنذارات.' });
  }
  const { rows } = await pool.query(`SELECT * FROM warnings ORDER BY created_at DESC LIMIT 100`);
  res.json({ ok: true, warnings: rows });
});

app.post('/api/warnings', requireAuth, async (req, res) => {
  if (!req.perms.canIssueWarnings && !req.perms.isFounder) {
    return res.status(403).json({ ok: false, error: 'لا تملك صلاحية إصدار الإنذارات.' });
  }
  const { targetDiscordId, reason } = req.body || {};
  if (!targetDiscordId || !reason) {
    return res.status(400).json({ ok: false, error: 'يرجى إدخال معرف العضو وسبب الإنذار.' });
  }
  const { rows } = await pool.query(
    `INSERT INTO warnings (target_discord_id, issued_by_discord_id, issued_by_username, reason)
     VALUES ($1, $2, $3, $4) RETURNING *`,
    [targetDiscordId, req.auth.discord_id, req.auth.username, reason]
  );
  await notifyDiscordId(targetDiscordId, 'WARNING', `صدر بحقك إنذار إداري: ${reason}`);
  await logAudit({
    actorName: req.auth.username,
    actorDiscordId: req.auth.discord_id,
    actionType: 'WARNING_ISSUED',
    targetData: { targetDiscordId, reason },
    resultStatus: 'SUCCESS',
  });
  res.json({ ok: true, warning: rows[0] });
});

// 11. المهمات (إنشاء للمؤسسين فقط، ومتابعة للمكلف)
app.get('/api/tasks', requireAuth, async (req, res) => {
  if (req.perms.bansOnlyMode) return res.status(403).json({ ok: false, error: 'غير مصرح.' });
  if (req.perms.isFounder) {
    const { rows } = await pool.query(`SELECT * FROM tasks ORDER BY created_at DESC LIMIT 100`);
    return res.json({ ok: true, tasks: rows });
  }
  const { rows } = await pool.query(
    `SELECT * FROM tasks WHERE assignee_discord_id = $1 ORDER BY created_at DESC LIMIT 50`,
    [req.auth.discord_id]
  );
  res.json({ ok: true, tasks: rows });
});

app.post('/api/tasks', requireAuth, async (req, res) => {
  if (!req.perms.isFounder) {
    return res.status(403).json({ ok: false, error: 'إنشاء المهمات وتوزيعها للمؤسسين فقط.' });
  }
  const { title, description, assigneeDiscordId, dueAt } = req.body || {};
  if (!title || !description || !assigneeDiscordId) {
    return res.status(400).json({ ok: false, error: 'يرجى إدخال عنوان المهمة ووصفها ومعرف المكلف.' });
  }
  const { rows } = await pool.query(
    `INSERT INTO tasks (title, description, assignee_discord_id, created_by_discord_id, due_at)
     VALUES ($1, $2, $3, $4, $5) RETURNING *`,
    [title, description, assigneeDiscordId, req.auth.discord_id, dueAt || null]
  );
  await notifyDiscordId(assigneeDiscordId, 'TASK_ASSIGNED', `تم تكليفك بمهمة جديدة: ${title}`);
  await logAudit({
    actorName: req.auth.username,
    actorDiscordId: req.auth.discord_id,
    actionType: 'TASK_CREATED',
    targetData: { taskId: rows[0].id, assigneeDiscordId },
    resultStatus: 'SUCCESS',
  });
  res.json({ ok: true, task: rows[0] });
});

// 12. السجل الإداري وسجل التدقيق (للمؤسسين فقط)
app.get('/api/owner/audit-logs', requireAuth, async (req, res) => {
  if (!req.perms.isFounder) {
    return res.status(403).json({ ok: false, error: 'السجل الإداري وسجل التدقيق للمؤسسين فقط.' });
  }
  const { rows } = await pool.query(`SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 150`);
  res.json({ ok: true, logs: rows });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Respect Master running on port ${PORT}`));
