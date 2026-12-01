-- جدول المستخدمين وحالتهم الحالية
CREATE TABLE users (
  id BIGSERIAL PRIMARY KEY,
  discord_id VARCHAR(32) UNIQUE NOT NULL,
  username VARCHAR(100) NOT NULL,
  avatar_url TEXT,
  presence_status VARCHAR(20) NOT NULL DEFAULT 'OFFLINE', -- ONLINE | OFFLINE
  last_login_at TIMESTAMPTZ,
  last_logout_at TIMESTAMPTZ,
  points INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- جدول الجلسات المستقلة لكل مستخدم (منع تداخل الجلسات)
CREATE TABLE sessions (
  id VARCHAR(128) PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  discord_id VARCHAR(32) NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- جدول ربط Discord Role ID يدوياً بمستوى الصلاحية (بدون اعتماد على الاسم أو التخمين)
-- المستويات المعتمدة: OWNER | CO_OWNER | SUPERVISION | UPPER_ADMIN | MID_ADMIN | LOWER_ADMIN | MEMBER
CREATE TABLE role_permissions (
  role_id VARCHAR(32) PRIMARY KEY,
  permission_level VARCHAR(30) NOT NULL,
  can_issue_warnings BOOLEAN NOT NULL DEFAULT FALSE,
  can_create_member_service_report BOOLEAN NOT NULL DEFAULT FALSE,
  can_submit_tx BOOLEAN NOT NULL DEFAULT FALSE,
  updated_by_discord_id VARCHAR(32),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- سجل الدخول والخروج المخصص لـ Owner و Co-Owner (آخر من سجل دخول وآخر من سجل خروج)
CREATE TABLE auth_activity_logs (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  discord_id VARCHAR(32) NOT NULL,
  username VARCHAR(100) NOT NULL,
  event_type VARCHAR(10) NOT NULL CHECK (event_type IN ('LOGIN', 'LOGOUT')),
  status_after VARCHAR(20) NOT NULL CHECK (status_after IN ('ONLINE', 'OFFLINE')),
  details JSONB DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_auth_activity_event_time ON auth_activity_logs (event_type, created_at DESC);
CREATE INDEX idx_auth_activity_user ON auth_activity_logs (discord_id, created_at DESC);

-- الحضور والانصراف
CREATE TABLE attendance_logs (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  discord_id VARCHAR(32) NOT NULL,
  check_in_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  check_out_at TIMESTAMPTZ,
  status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE'
);

-- التقارير
CREATE TABLE reports (
  id BIGSERIAL PRIMARY KEY,
  author_user_id BIGINT NOT NULL REFERENCES users(id),
  author_discord_id VARCHAR(32) NOT NULL,
  report_type VARCHAR(50) NOT NULL,
  content TEXT NOT NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'PENDING',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- طلبات TX
CREATE TABLE tx_requests (
  id BIGSERIAL PRIMARY KEY,
  requester_user_id BIGINT NOT NULL REFERENCES users(id),
  requester_discord_id VARCHAR(32) NOT NULL,
  requester_username VARCHAR(100) NOT NULL,
  payload TEXT NOT NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'PENDING', -- PENDING | APPROVED | REJECTED
  reviewed_by_discord_id VARCHAR(32),
  reviewed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- المهمات
CREATE TABLE tasks (
  id BIGSERIAL PRIMARY KEY,
  title VARCHAR(200) NOT NULL,
  description TEXT NOT NULL,
  assignee_discord_id VARCHAR(32) NOT NULL,
  created_by_discord_id VARCHAR(32) NOT NULL,
  due_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ,
  status VARCHAR(20) NOT NULL DEFAULT 'IN_PROGRESS',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- الإنذارات
CREATE TABLE warnings (
  id BIGSERIAL PRIMARY KEY,
  target_discord_id VARCHAR(32) NOT NULL,
  issued_by_discord_id VARCHAR(32) NOT NULL,
  reason TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- الباندات والأدلة (إلزامية وجود دليل/فيديو)
CREATE TABLE bans (
  id BIGSERIAL PRIMARY KEY,
  target_username VARCHAR(100) NOT NULL,
  target_discord_id VARCHAR(32) NOT NULL,
  reason TEXT NOT NULL,
  evidence_url TEXT NOT NULL,
  issued_by_username VARCHAR(100) NOT NULL,
  issued_by_discord_id VARCHAR(32) NOT NULL,
  appeal_notes TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- النقاط والإنجازات
CREATE TABLE point_events (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES users(id),
  discord_id VARCHAR(32) NOT NULL,
  source_key VARCHAR(120) UNIQUE NOT NULL, -- لمنع تكرار احتساب النقاط
  source_label VARCHAR(120) NOT NULL,
  points_delta INTEGER NOT NULL,
  promotion_note TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- الاجتماعات والإعلانات
CREATE TABLE announcements (
  id BIGSERIAL PRIMARY KEY,
  title VARCHAR(200) NOT NULL,
  body TEXT NOT NULL,
  created_by_discord_id VARCHAR(32) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE meetings (
  id BIGSERIAL PRIMARY KEY,
  topic VARCHAR(200) NOT NULL,
  scheduled_at TIMESTAMPTZ NOT NULL,
  attendance_list JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_by_discord_id VARCHAR(32) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- الإشعارات الداخلية
CREATE TABLE notifications (
  id BIGSERIAL PRIMARY KEY,
  recipient_discord_id VARCHAR(32) NOT NULL,
  category VARCHAR(40) NOT NULL,
  message TEXT NOT NULL,
  is_read BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- السجل الإداري وسجل التدقيق (غير قابل للتلاعب من الإداريين العاديين)
CREATE TABLE audit_logs (
  id BIGSERIAL PRIMARY KEY,
  actor_name VARCHAR(100) NOT NULL,
  actor_discord_id VARCHAR(32) NOT NULL,
  action_type VARCHAR(60) NOT NULL,
  target_data JSONB NOT NULL DEFAULT '{}'::jsonb,
  result_status VARCHAR(20) NOT NULL,
  log_kind VARCHAR(20) NOT NULL DEFAULT 'ADMIN', -- ADMIN | AUDIT
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
