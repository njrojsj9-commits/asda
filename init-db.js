import pg from 'pg';

const { Pool } = pg;
const pool = new Pool({ connectionString: process.env.DATABASE_URL });

const SQL = `
CREATE TABLE IF NOT EXISTS users (
  id BIGSERIAL PRIMARY KEY,
  discord_id VARCHAR(32) UNIQUE NOT NULL,
  username VARCHAR(100) NOT NULL,
  avatar_url TEXT,
  presence_status VARCHAR(20) NOT NULL DEFAULT 'OFFLINE',
  last_login_at TIMESTAMPTZ,
  last_logout_at TIMESTAMPTZ,
  points INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS sessions (
  id VARCHAR(128) PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  discord_id VARCHAR(32) NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS role_permissions (
  role_id VARCHAR(32) PRIMARY KEY,
  role_label VARCHAR(120) NOT NULL,
  permission_level VARCHAR(30) NOT NULL,
  can_issue_warnings BOOLEAN NOT NULL DEFAULT FALSE,
  can_create_member_service_report BOOLEAN NOT NULL DEFAULT FALSE,
  can_submit_tx BOOLEAN NOT NULL DEFAULT FALSE,
  updated_by_discord_id VARCHAR(32),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS auth_activity_logs (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  discord_id VARCHAR(32) NOT NULL,
  username VARCHAR(100) NOT NULL,
  event_type VARCHAR(10) NOT NULL CHECK (event_type IN ('LOGIN', 'LOGOUT')),
  status_after VARCHAR(20) NOT NULL CHECK (status_after IN ('ONLINE', 'OFFLINE')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_auth_logs_event ON auth_activity_logs (event_type, created_at DESC);

CREATE TABLE IF NOT EXISTS attendance_logs (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  discord_id VARCHAR(32) NOT NULL,
  username VARCHAR(100) NOT NULL,
  check_in_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  check_out_at TIMESTAMPTZ,
  status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE'
);

CREATE TABLE IF NOT EXISTS reports (
  id BIGSERIAL PRIMARY KEY,
  author_user_id BIGINT NOT NULL REFERENCES users(id),
  author_discord_id VARCHAR(32) NOT NULL,
  author_username VARCHAR(100) NOT NULL,
  category VARCHAR(40) NOT NULL DEFAULT 'GENERAL',
  report_type VARCHAR(60) NOT NULL,
  details TEXT NOT NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'OPEN',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tx_requests (
  id BIGSERIAL PRIMARY KEY,
  requester_user_id BIGINT NOT NULL REFERENCES users(id),
  requester_discord_id VARCHAR(32) NOT NULL,
  requester_username VARCHAR(100) NOT NULL,
  payload TEXT NOT NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'PENDING',
  reviewed_by_discord_id VARCHAR(32),
  reviewed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tasks (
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

CREATE TABLE IF NOT EXISTS warnings (
  id BIGSERIAL PRIMARY KEY,
  target_discord_id VARCHAR(32) NOT NULL,
  issued_by_discord_id VARCHAR(32) NOT NULL,
  issued_by_username VARCHAR(100) NOT NULL,
  reason TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS bans (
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

CREATE TABLE IF NOT EXISTS point_events (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES users(id),
  discord_id VARCHAR(32) NOT NULL,
  source_key VARCHAR(120) UNIQUE NOT NULL,
  source_label VARCHAR(120) NOT NULL,
  points_delta INTEGER NOT NULL,
  promotion_note TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS announcements (
  id BIGSERIAL PRIMARY KEY,
  title VARCHAR(200) NOT NULL,
  body TEXT NOT NULL,
  created_by_discord_id VARCHAR(32) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS meetings (
  id BIGSERIAL PRIMARY KEY,
  topic VARCHAR(200) NOT NULL,
  scheduled_at TIMESTAMPTZ NOT NULL,
  attendance_list JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_by_discord_id VARCHAR(32) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS notifications (
  id BIGSERIAL PRIMARY KEY,
  recipient_discord_id VARCHAR(32) NOT NULL,
  category VARCHAR(40) NOT NULL,
  message TEXT NOT NULL,
  is_read BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id BIGSERIAL PRIMARY KEY,
  actor_name VARCHAR(100) NOT NULL,
  actor_discord_id VARCHAR(32) NOT NULL,
  action_type VARCHAR(60) NOT NULL,
  target_data JSONB NOT NULL DEFAULT '{}'::jsonb,
  result_status VARCHAR(20) NOT NULL,
  log_kind VARCHAR(20) NOT NULL DEFAULT 'ADMIN',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO role_permissions (
  role_id, role_label, permission_level,
  can_issue_warnings, can_create_member_service_report, can_submit_tx
) VALUES
  ('1532855006393405592', 'اونر', 'OWNER', TRUE, TRUE, TRUE),
  ('1556264729817915422', 'كو اونر', 'CO_OWNER', TRUE, TRUE, TRUE),
  ('1532855018972250133', 'مسؤول الإدارة العليا', 'UPPER_ADMIN', FALSE, FALSE, TRUE),
  ('1532855021690159276', 'تيم وان', 'UPPER_ADMIN', FALSE, FALSE, TRUE),
  ('1532855022994591975', 'تيم تو', 'UPPER_ADMIN', FALSE, FALSE, TRUE),
  ('1532855024755937410', 'تيم ثري', 'UPPER_ADMIN', FALSE, FALSE, TRUE),
  ('1558412133602037780', 'إدارة عليا', 'UPPER_ADMIN', FALSE, FALSE, TRUE),
  ('1532855031131406556', 'مسؤول إدارة', 'MID_ADMIN', TRUE, FALSE, TRUE),
  ('1532855033446535348', 'نائب مسؤول إدارة', 'MID_ADMIN', TRUE, FALSE, TRUE),
  ('1532855036386738417', 'مشرف إدارة', 'MID_ADMIN', TRUE, FALSE, TRUE),
  ('1532855055399780393', 'أدمن مينجمنت', 'MID_ADMIN', FALSE, FALSE, TRUE),
  ('1532855056678785134', 'ديركتور', 'MID_ADMIN', FALSE, FALSE, TRUE),
  ('1532855058054516848', 'إكسكيوتف', 'MID_ADMIN', FALSE, FALSE, TRUE),
  ('1532855060210385007', 'كونسل', 'MID_ADMIN', FALSE, FALSE, TRUE),
  ('1532855061678653470', 'كومندر', 'MID_ADMIN', FALSE, FALSE, TRUE),
  ('1532855063008120998', 'هيد أدمن', 'MID_ADMIN', FALSE, FALSE, TRUE),
  ('1532855067164545226', 'سوبر أدمن', 'LOWER_ADMIN', FALSE, FALSE, TRUE),
  ('1532855068548927680', 'أدمن', 'LOWER_ADMIN', FALSE, FALSE, TRUE),
  ('1532855070570578180', 'سبوفر', 'LOWER_ADMIN', FALSE, FALSE, TRUE),
  ('1532855071937663256', 'أوبريتور', 'LOWER_ADMIN', FALSE, FALSE, TRUE),
  ('1532855073917632592', 'ميدكتور', 'LOWER_ADMIN', FALSE, FALSE, TRUE),
  ('1532855075511210015', 'ترستد / مود / تريل', 'LOWER_ADMIN', FALSE, FALSE, TRUE),
  ('1532855076975018137', 'سبورت', 'LOWER_ADMIN', FALSE, FALSE, TRUE),
  ('1532855079986663424', 'ستاف', 'LOWER_ADMIN', FALSE, FALSE, TRUE),
  ('1532855108801531996', 'مسؤول الرقابة', 'SUPERVISION', TRUE, FALSE, TRUE),
  ('1532855111204868156', 'نائب مسؤول الرقابة', 'SUPERVISION', TRUE, FALSE, TRUE),
  ('1532855154489950269', 'Ban Team', 'BAN_ONLY', FALSE, FALSE, FALSE),
  ('1532855152732540928', 'Ban Manager', 'BAN_ONLY', FALSE, FALSE, FALSE)
ON CONFLICT (role_id) DO UPDATE SET
  role_label = EXCLUDED.role_label,
  permission_level = EXCLUDED.permission_level,
  can_issue_warnings = EXCLUDED.can_issue_warnings,
  can_create_member_service_report = EXCLUDED.can_create_member_service_report,
  can_submit_tx = EXCLUDED.can_submit_tx,
  updated_at = NOW();
`;

async function run() {
  if (!process.env.DATABASE_URL) {
    console.error('DATABASE_URL غير مضبوط.');
    process.exit(1);
  }
  await pool.query(SQL);
  console.log('Respect Master DB initialized successfully.');
  await pool.end();
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
