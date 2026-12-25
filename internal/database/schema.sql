CREATE TABLE IF NOT EXISTS users (
  id                     uuid PRIMARY KEY,
  email                  text NOT NULL UNIQUE,
  kdf_salt               text NOT NULL,
  kdf_params             jsonb NOT NULL,
  auth_hash              text NOT NULL,
  protected_key          text NOT NULL,
  public_key             text NOT NULL,
  protected_private_key  text NOT NULL,
  totp_secret            text,
  totp_pending           text,
  totp_last_step         bigint,
  created_at             timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE users ADD COLUMN IF NOT EXISTS locale text;
ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar bytea;
ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_type text;
ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_updated_at timestamptz;

CREATE TABLE IF NOT EXISTS orgs (
  id           uuid PRIMARY KEY,
  name         text NOT NULL,
  require_2fa  boolean NOT NULL DEFAULT false,
  created_at   timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE orgs ALTER COLUMN require_2fa SET DEFAULT false;
ALTER TABLE orgs ADD COLUMN IF NOT EXISTS avatar bytea;
ALTER TABLE orgs ADD COLUMN IF NOT EXISTS avatar_type text;
ALTER TABLE orgs ADD COLUMN IF NOT EXISTS avatar_updated_at timestamptz;

CREATE TABLE IF NOT EXISTS org_members (
  org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role        text NOT NULL CHECK (role IN ('owner', 'manager', 'member')),
  status      text NOT NULL CHECK (status IN ('pending', 'active', 'removed')),
  org_key     text,
  joined_at   timestamptz NOT NULL DEFAULT now(),
  removed_at  timestamptz,
  PRIMARY KEY (org_id, user_id)
);

CREATE TABLE IF NOT EXISTS invites (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id       uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  role         text NOT NULL CHECK (role IN ('manager', 'member')),
  email        text,
  token_hash   text NOT NULL,
  created_by   uuid REFERENCES users(id) ON DELETE SET NULL,
  expires_at   timestamptz NOT NULL,
  accepted_by  uuid REFERENCES users(id) ON DELETE SET NULL,
  accepted_at  timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS clients (
  id          uuid PRIMARY KEY,
  org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  data        text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS projects (
  id          uuid PRIMARY KEY,
  org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  client_id   uuid REFERENCES clients(id) ON DELETE SET NULL,
  data        text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE projects ALTER COLUMN client_id DROP NOT NULL;
ALTER TABLE projects DROP CONSTRAINT IF EXISTS projects_client_id_fkey;
ALTER TABLE projects ADD CONSTRAINT projects_client_id_fkey FOREIGN KEY (client_id) REFERENCES clients(id) ON DELETE SET NULL;

CREATE TABLE IF NOT EXISTS project_keys (
  project_id   uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  wrapped_key  text NOT NULL,
  expires_at   timestamptz,
  granted_by   uuid REFERENCES users(id) ON DELETE SET NULL,
  granted_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (project_id, user_id)
);

CREATE TABLE IF NOT EXISTS items (
  id            uuid PRIMARY KEY,
  project_id    uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  meta          text NOT NULL,
  secret        text NOT NULL,
  rotate_after  timestamptz,
  created_by    uuid REFERENCES users(id) ON DELETE SET NULL,
  updated_by    uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS items_project ON items(project_id);

CREATE TABLE IF NOT EXISTS access_log (
  id          bigserial PRIMARY KEY,
  org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  user_id     uuid REFERENCES users(id) ON DELETE SET NULL,
  project_id  uuid,
  item_id     uuid,
  action      text NOT NULL,
  details     jsonb NOT NULL DEFAULT '{}',
  ip          text,
  at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS access_log_org_at ON access_log(org_id, at DESC);
CREATE INDEX IF NOT EXISTS access_log_user_action ON access_log(org_id, user_id, action);

CREATE TABLE IF NOT EXISTS requests (
  id                     uuid PRIMARY KEY,
  org_id                 uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  project_id             uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  token_hash             text NOT NULL,
  message                text NOT NULL DEFAULT '',
  templates              jsonb NOT NULL,
  public_key             text NOT NULL,
  protected_private_key  text NOT NULL,
  created_by             uuid REFERENCES users(id) ON DELETE SET NULL,
  expires_at             timestamptz NOT NULL,
  status                 text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'submitted', 'imported', 'cancelled')),
  submission             text,
  submitted_at           timestamptz,
  created_at             timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS server_secrets (
  name   text PRIMARY KEY,
  value  text NOT NULL
);

CREATE TABLE IF NOT EXISTS org_roles (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  name        text NOT NULL DEFAULT '',
  preset      text,
  perms       text[] NOT NULL DEFAULT '{}',
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS org_roles_org ON org_roles(org_id);
ALTER TABLE org_members ADD COLUMN IF NOT EXISTS role_id uuid REFERENCES org_roles(id) ON DELETE SET NULL;
ALTER TABLE invites ADD COLUMN IF NOT EXISTS role_id uuid REFERENCES org_roles(id) ON DELETE SET NULL;

CREATE TABLE IF NOT EXISTS grants (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  target_kind   text NOT NULL CHECK (target_kind IN ('org', 'client', 'project')),
  target_id     uuid NOT NULL,
  subject_kind  text NOT NULL CHECK (subject_kind IN ('user', 'role')),
  subject_id    uuid NOT NULL,
  perms         text[] NOT NULL,
  expires_at    timestamptz,
  granted_by    uuid REFERENCES users(id) ON DELETE SET NULL,
  granted_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (target_kind, target_id, subject_kind, subject_id)
);
CREATE INDEX IF NOT EXISTS grants_org ON grants(org_id);
ALTER TABLE projects ADD COLUMN IF NOT EXISTS restricted boolean NOT NULL DEFAULT false;
ALTER TABLE clients ADD COLUMN IF NOT EXISTS restricted boolean NOT NULL DEFAULT false;

ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_policy text NOT NULL DEFAULT 'always';

CREATE TABLE IF NOT EXISTS user_ips (
  user_id  uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  ip       text NOT NULL,
  seen_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, ip)
);

CREATE TABLE IF NOT EXISTS unlock_devices (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id       uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  method        text NOT NULL CHECK (method IN ('none', 'pin', 'totp')),
  secret        text NOT NULL,
  pin_hash      text,
  failures      integer NOT NULL DEFAULT 0,
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_used_at  timestamptz
);
CREATE INDEX IF NOT EXISTS unlock_devices_user ON unlock_devices(user_id);

ALTER TABLE items ADD COLUMN IF NOT EXISTS deleted_at timestamptz;
ALTER TABLE items ADD COLUMN IF NOT EXISTS deleted_by uuid REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE projects ADD COLUMN IF NOT EXISTS deleted_at timestamptz;
ALTER TABLE projects ADD COLUMN IF NOT EXISTS deleted_by uuid REFERENCES users(id) ON DELETE SET NULL;

CREATE TABLE IF NOT EXISTS sessions (
  id             uuid PRIMARY KEY,
  user_id        uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind           text NOT NULL,
  ip             text,
  user_agent     text,
  unlock_device  uuid,
  created_at     timestamptz NOT NULL DEFAULT now(),
  last_seen_at   timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz NOT NULL,
  revoked_at     timestamptz
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
ALTER TABLE unlock_devices ADD COLUMN IF NOT EXISTS session_id uuid;

ALTER TABLE users ADD COLUMN IF NOT EXISTS recovery_key text;
ALTER TABLE users ADD COLUMN IF NOT EXISTS recovery_auth text;
ALTER TABLE users ADD COLUMN IF NOT EXISTS recovery_created_at timestamptz;
ALTER TABLE users ADD COLUMN IF NOT EXISTS secret_key_id text;
ALTER TABLE users ADD COLUMN IF NOT EXISTS protected_secret_key text;

CREATE TABLE IF NOT EXISTS totp_backup_codes (
  user_id    uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash  text NOT NULL,
  used_at    timestamptz,
  PRIMARY KEY (user_id, code_hash)
);

CREATE TABLE IF NOT EXISTS favorites (
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  item_id     uuid NOT NULL REFERENCES items(id) ON DELETE CASCADE,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, item_id)
);

ALTER TABLE items ADD COLUMN IF NOT EXISTS rotate_checked_at timestamptz;
ALTER TABLE items ADD COLUMN IF NOT EXISTS rotate_checked_by uuid REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE orgs ADD COLUMN IF NOT EXISTS require_approval boolean NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS pending_changes (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id           uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  project_id       uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  item_id          uuid,
  kind             text NOT NULL,
  payload          jsonb NOT NULL DEFAULT '{}',
  base_updated_at  timestamptz,
  created_by       uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  status           text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'cancelled')),
  decided_by       uuid REFERENCES users(id) ON DELETE SET NULL,
  decided_at       timestamptz,
  comment          text
);
CREATE INDEX IF NOT EXISTS pending_changes_org ON pending_changes(org_id, status);
CREATE INDEX IF NOT EXISTS pending_changes_item ON pending_changes(item_id) WHERE status = 'pending';

ALTER TABLE orgs ADD COLUMN IF NOT EXISTS description text NOT NULL DEFAULT '';
ALTER TABLE orgs ADD COLUMN IF NOT EXISTS website text NOT NULL DEFAULT '';
ALTER TABLE orgs ADD COLUMN IF NOT EXISTS contact_email text NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS icon_cache (
  domain        text PRIMARY KEY,
  content_type  text,
  data          bytea,
  fetched_at    timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE unlock_devices DROP CONSTRAINT IF EXISTS unlock_devices_method_check;
ALTER TABLE unlock_devices ADD CONSTRAINT unlock_devices_method_check CHECK (method IN ('none', 'pin', 'totp', 'passkey'));
ALTER TABLE unlock_devices ADD COLUMN IF NOT EXISTS credential_id text;
ALTER TABLE unlock_devices ADD COLUMN IF NOT EXISTS credential_key bytea;
ALTER TABLE unlock_devices ADD COLUMN IF NOT EXISTS credential_alg integer;
ALTER TABLE unlock_devices ADD COLUMN IF NOT EXISTS credential_origin text;
ALTER TABLE unlock_devices ADD COLUMN IF NOT EXISTS sign_count bigint NOT NULL DEFAULT 0;
ALTER TABLE unlock_devices ADD COLUMN IF NOT EXISTS challenge text;
ALTER TABLE unlock_devices ADD COLUMN IF NOT EXISTS challenge_at timestamptz;

ALTER TABLE users ADD COLUMN IF NOT EXISTS theme text CHECK (theme IN ('system', 'light', 'dark'));
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS client_key text;

ALTER TABLE orgs ADD COLUMN IF NOT EXISTS plan text NOT NULL DEFAULT 'free' CHECK (plan IN ('free', 'pro', 'agency'));
ALTER TABLE orgs ADD COLUMN IF NOT EXISTS plan_until timestamptz;
ALTER TABLE orgs ADD COLUMN IF NOT EXISTS plan_extra_seats integer NOT NULL DEFAULT 0;
ALTER TABLE orgs ADD COLUMN IF NOT EXISTS plan_note text NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS plan_changes (
  id           bigserial PRIMARY KEY,
  org_id       uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  plan         text NOT NULL,
  plan_until   timestamptz,
  extra_seats  integer NOT NULL DEFAULT 0,
  note         text NOT NULL DEFAULT '',
  at           timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS plan_changes_org ON plan_changes(org_id, at DESC);

CREATE TABLE IF NOT EXISTS payments (
  id           bigserial PRIMARY KEY,
  provider     text NOT NULL,
  sale_id      text NOT NULL,
  email        text NOT NULL DEFAULT '',
  plan         text NOT NULL DEFAULT '',
  recurrence   text NOT NULL DEFAULT '',
  amount_cents integer NOT NULL DEFAULT 0,
  currency     text NOT NULL DEFAULT 'usd',
  org_id       uuid REFERENCES orgs(id) ON DELETE SET NULL,
  status       text NOT NULL,
  at           timestamptz NOT NULL DEFAULT now(),
  UNIQUE (provider, sale_id)
);
CREATE INDEX IF NOT EXISTS payments_at ON payments(at DESC);
ALTER TABLE payments ADD COLUMN IF NOT EXISTS prev_plan text;
ALTER TABLE payments ADD COLUMN IF NOT EXISTS prev_until timestamptz;
ALTER TABLE payments ADD COLUMN IF NOT EXISTS new_until timestamptz;

CREATE TABLE IF NOT EXISTS plan_catalog (
  id         boolean PRIMARY KEY DEFAULT true CHECK (id),
  config     jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS billing_settings (
  id         boolean PRIMARY KEY DEFAULT true CHECK (id),
  provider   text NOT NULL CHECK (provider IN ('paddle', 'gumroad')),
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS root_admins (
  email      text PRIMARY KEY,
  added_by   text NOT NULL DEFAULT '',
  added_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS shares (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  cipher     text NOT NULL,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS shares_expires ON shares(expires_at);

CREATE TABLE IF NOT EXISTS promo_codes (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id     uuid UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  code        text NOT NULL UNIQUE,
  percent     integer NOT NULL CHECK (percent BETWEEN 1 AND 100),
  story       text NOT NULL DEFAULT '',
  source      text NOT NULL DEFAULT 'story' CHECK (source IN ('story', 'root')),
  note        text NOT NULL DEFAULT '',
  max_uses    integer NOT NULL DEFAULT 1 CHECK (max_uses >= 1),
  uses        integer NOT NULL DEFAULT 0,
  created_by  text NOT NULL DEFAULT '',
  gumroad_id  text,
  created_at  timestamptz NOT NULL DEFAULT now(),
  used_at     timestamptz,
  sale_id     text
);
ALTER TABLE promo_codes ADD COLUMN IF NOT EXISTS plan text NOT NULL DEFAULT '';
ALTER TABLE promo_codes ADD COLUMN IF NOT EXISTS revoked_at timestamptz;
CREATE TABLE IF NOT EXISTS promo_holds (
  user_id    uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  code       text NOT NULL REFERENCES promo_codes(code) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  used_at    timestamptz
);
CREATE INDEX IF NOT EXISTS promo_holds_code ON promo_holds (code);
CREATE TABLE IF NOT EXISTS user_events (
  id          bigserial PRIMARY KEY,
  user_id     uuid REFERENCES users(id) ON DELETE SET NULL,
  email       text NOT NULL DEFAULT '',
  kind        text NOT NULL,
  result      text NOT NULL DEFAULT 'ok',
  ip          text,
  user_agent  text,
  details     jsonb NOT NULL DEFAULT '{}',
  at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS user_events_user_at ON user_events (user_id, at DESC);
CREATE INDEX IF NOT EXISTS user_events_email_at ON user_events (email, at DESC);
CREATE TABLE IF NOT EXISTS telegram_contacts (
  tg_user_id  bigint PRIMARY KEY,
  chat_id     bigint NOT NULL,
  username    text NOT NULL DEFAULT '',
  first_name  text NOT NULL DEFAULT '',
  phone       text,
  phone_at    timestamptz,
  updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS telegram_links (
  user_id     uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  tg_user_id  bigint NOT NULL UNIQUE,
  chat_id     bigint NOT NULL,
  username    text NOT NULL DEFAULT '',
  linked_at   timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS telegram_link_codes (
  code_hash   text PRIMARY KEY,
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at  timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS telegram_link_codes_user ON telegram_link_codes (user_id);
CREATE TABLE IF NOT EXISTS telegram_support (
  support_message_id bigint PRIMARY KEY,
  chat_id            bigint NOT NULL,
  at                 timestamptz NOT NULL DEFAULT now()
);
DROP TABLE IF EXISTS telegram_support;
DROP TABLE IF EXISTS telegram_tickets;
CREATE TABLE IF NOT EXISTS telegram_messages (
  id            bigserial PRIMARY KEY,
  chat_id       bigint NOT NULL,
  from_support  boolean NOT NULL DEFAULT false,
  author        text NOT NULL DEFAULT '',
  body          text NOT NULL,
  at            timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS telegram_messages_chat ON telegram_messages (chat_id, id);
ALTER TABLE telegram_contacts ADD COLUMN IF NOT EXISTS support_read_id bigint NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN IF NOT EXISTS banned_at timestamptz;
ALTER TABLE users ADD COLUMN IF NOT EXISTS banned_reason text NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS bans (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id          uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  message          text NOT NULL DEFAULT '',
  allow_backup     boolean NOT NULL DEFAULT false,
  status           text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'final', 'lifted')),
  created_by       text NOT NULL DEFAULT '',
  created_at       timestamptz NOT NULL DEFAULT now(),
  closed_by        text,
  closed_at        timestamptz,
  support_read_id  bigint NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS bans_user ON bans (user_id, created_at DESC);
CREATE TABLE IF NOT EXISTS ban_messages (
  id            bigserial PRIMARY KEY,
  ban_id        uuid NOT NULL REFERENCES bans(id) ON DELETE CASCADE,
  from_support  boolean NOT NULL,
  author        text NOT NULL DEFAULT '',
  body          text NOT NULL,
  at            timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ban_messages_ban ON ban_messages (ban_id, id);
INSERT INTO bans (user_id, created_by, created_at)
SELECT u.id, 'support', u.banned_at FROM users u
WHERE u.banned_at IS NOT NULL AND NOT EXISTS (SELECT 1 FROM bans b WHERE b.user_id = u.id AND b.status <> 'lifted');
CREATE TABLE IF NOT EXISTS status_checks (
  component      text NOT NULL,
  bucket         timestamptz NOT NULL,
  ok             integer NOT NULL DEFAULT 0,
  degraded       integer NOT NULL DEFAULT 0,
  failed         integer NOT NULL DEFAULT 0,
  latency_sum    bigint NOT NULL DEFAULT 0,
  latency_count  integer NOT NULL DEFAULT 0,
  latency_max    integer NOT NULL DEFAULT 0,
  PRIMARY KEY (component, bucket)
);
CREATE INDEX IF NOT EXISTS status_checks_bucket ON status_checks (bucket);
CREATE TABLE IF NOT EXISTS status_incidents (
  id           bigint GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
  component    text NOT NULL,
  severity     text NOT NULL,
  started_at   timestamptz NOT NULL DEFAULT now(),
  resolved_at  timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS status_incidents_open ON status_incidents (component) WHERE resolved_at IS NULL;
CREATE INDEX IF NOT EXISTS status_incidents_started ON status_incidents (started_at DESC);
CREATE TABLE IF NOT EXISTS status_latest (
  component   text PRIMARY KEY,
  state       text NOT NULL,
  latency_ms  integer,
  checked_at  timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS status_incident_updates (
  id           bigint GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
  incident_id  bigint NOT NULL REFERENCES status_incidents(id) ON DELETE CASCADE,
  stage        text NOT NULL,
  at           timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS status_incident_updates_incident ON status_incident_updates (incident_id, at);
CREATE TABLE IF NOT EXISTS status_jobs (
  name    text PRIMARY KEY,
  ran_at  timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS status_regions (
  target      text NOT NULL,
  country     text NOT NULL,
  state       text NOT NULL,
  reason      text NOT NULL,
  probes      integer NOT NULL DEFAULT 0,
  succeeded   integer NOT NULL DEFAULT 0,
  failed      integer NOT NULL DEFAULT 0,
  networks    integer NOT NULL DEFAULT 0,
  checked_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (target, country)
);

ALTER TABLE items ADD COLUMN IF NOT EXISTS has_totp boolean NOT NULL DEFAULT false;
ALTER TABLE items ADD COLUMN IF NOT EXISTS passkey_tag text;

ALTER TABLE orgs ADD COLUMN IF NOT EXISTS billing jsonb;
CREATE TABLE IF NOT EXISTS paddle_events (
  event_id   text PRIMARY KEY,
  event_type text NOT NULL,
  at         timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS paddle_customers (
  customer_id text PRIMARY KEY,
  email       text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS paddle_subscriptions (
  subscription_id         text PRIMARY KEY,
  customer_id             text NOT NULL REFERENCES paddle_customers(customer_id),
  org_id                  uuid REFERENCES orgs(id) ON DELETE SET NULL,
  status                  text NOT NULL,
  price_id                text NOT NULL,
  product_id              text NOT NULL,
  plan                    text NOT NULL DEFAULT '',
  period                  text NOT NULL DEFAULT '',
  seats                   integer NOT NULL DEFAULT 0,
  currency                text NOT NULL DEFAULT '',
  current_period_ends_at  timestamptz,
  scheduled_change_action text,
  scheduled_change_at     timestamptz,
  paddle_updated_at       timestamptz,
  created_at              timestamptz NOT NULL DEFAULT now(),
  updated_at              timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS paddle_subscriptions_org ON paddle_subscriptions(org_id);

CREATE TABLE IF NOT EXISTS signup_pages (
  day    date NOT NULL,
  page   text NOT NULL,
  count  integer NOT NULL DEFAULT 0,
  PRIMARY KEY (day, page)
);

ALTER TABLE sessions ADD COLUMN IF NOT EXISTS label text;
ALTER TABLE unlock_devices ADD COLUMN IF NOT EXISTS label text;
