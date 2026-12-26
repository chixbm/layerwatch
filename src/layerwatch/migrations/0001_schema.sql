-- Shared by PostgreSQL and SQLite. Times are BIGINT microseconds since the Unix epoch, and JSON
-- is canonical TEXT, so both engines hash and replay identical bytes.
CREATE TABLE tenants (
  tenant_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  created_at BIGINT NOT NULL,
  requests_per_minute BIGINT,
  records_per_minute BIGINT,
  retention_days BIGINT,
  last_claimed_at BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE api_keys (
  key_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants (tenant_id),
  prefix TEXT NOT NULL UNIQUE,
  salt TEXT NOT NULL,
  key_hash TEXT NOT NULL,
  hash_alg TEXT NOT NULL,
  name TEXT NOT NULL,
  scopes TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  created_by TEXT NOT NULL,
  expires_at BIGINT,
  revoked_at BIGINT,
  rotated_from TEXT,
  last_used_at BIGINT
);
CREATE INDEX api_keys_tenant ON api_keys (tenant_id, created_at);

CREATE TABLE idempotency_keys (
  tenant_id TEXT NOT NULL REFERENCES tenants (tenant_id),
  idem_key TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  response TEXT,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, idem_key)
);
CREATE INDEX idempotency_age ON idempotency_keys (tenant_id, created_at);

CREATE TABLE events (
  tenant_id TEXT NOT NULL REFERENCES tenants (tenant_id),
  event_id TEXT NOT NULL,
  host_id TEXT NOT NULL,
  layer TEXT NOT NULL CHECK (layer IN ('network', 'tls', 'dns', 'host')),
  ts BIGINT NOT NULL,
  received_at BIGINT NOT NULL,
  payload TEXT NOT NULL,
  payload_hash TEXT NOT NULL,
  request_id TEXT NOT NULL,
  PRIMARY KEY (tenant_id, event_id)
);
CREATE INDEX events_host_time ON events (tenant_id, host_id, ts, event_id);
CREATE INDEX events_age ON events (tenant_id, ts);

CREATE TABLE dead_letters (
  tenant_id TEXT NOT NULL REFERENCES tenants (tenant_id),
  dead_letter_id TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  request_id TEXT NOT NULL,
  record_index BIGINT NOT NULL,
  reason TEXT NOT NULL,
  errors TEXT NOT NULL,
  raw_redacted TEXT,
  raw_sha256 TEXT NOT NULL,
  raw_bytes BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, dead_letter_id)
);
CREATE INDEX dead_letters_time ON dead_letters (tenant_id, created_at, dead_letter_id);

-- One row per host and 10-minute bucket. `summary` is what the baseline learns from.
CREATE TABLE host_buckets (
  tenant_id TEXT NOT NULL REFERENCES tenants (tenant_id),
  host_id TEXT NOT NULL,
  bucket_start BIGINT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('pending', 'done', 'failed')),
  due_at BIGINT NOT NULL,
  attempts BIGINT NOT NULL DEFAULT 0,
  last_error TEXT,
  request_id TEXT NOT NULL,
  evaluated_at BIGINT,
  decision_hash TEXT,
  summary TEXT,
  PRIMARY KEY (tenant_id, host_id, bucket_start)
);
CREATE INDEX host_buckets_state ON host_buckets (tenant_id, state);

-- One row per host with work, so a host's windows are always evaluated serially and in order.
CREATE TABLE host_queue (
  tenant_id TEXT NOT NULL REFERENCES tenants (tenant_id),
  host_id TEXT NOT NULL,
  due_at BIGINT NOT NULL,
  lease_owner TEXT,
  lease_until BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, host_id)
);
CREATE INDEX host_queue_due ON host_queue (due_at);

CREATE TABLE baselines (
  tenant_id TEXT NOT NULL REFERENCES tenants (tenant_id),
  host_id TEXT NOT NULL,
  as_of BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  snapshot TEXT NOT NULL,
  PRIMARY KEY (tenant_id, host_id)
);

CREATE TABLE alerts (
  tenant_id TEXT NOT NULL REFERENCES tenants (tenant_id),
  alert_id TEXT NOT NULL,
  host_id TEXT NOT NULL,
  window_start BIGINT NOT NULL,
  window_end BIGINT NOT NULL,
  created_at BIGINT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('open', 'suppressed', 'superseded')),
  status_reason TEXT,
  severity TEXT NOT NULL,
  severity_rank BIGINT NOT NULL,
  score BIGINT NOT NULL,
  dedup_key TEXT NOT NULL,
  rule_set_version TEXT NOT NULL,
  rule_set_digest TEXT NOT NULL,
  input_hash TEXT NOT NULL,
  decision_hash TEXT NOT NULL,
  detail TEXT NOT NULL,
  request_id TEXT NOT NULL,
  PRIMARY KEY (tenant_id, alert_id)
);
CREATE INDEX alerts_time ON alerts (tenant_id, created_at, alert_id);
CREATE INDEX alerts_cooldown ON alerts (tenant_id, host_id, dedup_key, window_end);
CREATE INDEX alerts_window ON alerts (tenant_id, host_id, window_end);

-- Everything needed to re-run a decision, shared by the alerts of one evaluation.
CREATE TABLE decision_inputs (
  tenant_id TEXT NOT NULL REFERENCES tenants (tenant_id),
  input_hash TEXT NOT NULL,
  host_id TEXT NOT NULL,
  window_start BIGINT NOT NULL,
  window_end BIGINT NOT NULL,
  event_ids TEXT NOT NULL,
  baseline TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, input_hash)
);
CREATE INDEX decision_inputs_window ON decision_inputs (tenant_id, host_id, window_start, window_end);

CREATE TABLE suppressions (
  tenant_id TEXT NOT NULL REFERENCES tenants (tenant_id),
  suppression_id TEXT NOT NULL,
  name TEXT NOT NULL,
  reason TEXT NOT NULL,
  host_pattern TEXT,
  entity_pattern TEXT,
  rule_codes TEXT,
  max_severity_rank BIGINT NOT NULL,
  created_at BIGINT NOT NULL,
  created_by TEXT NOT NULL,
  expires_at BIGINT NOT NULL,
  revoked_at BIGINT,
  revoked_by TEXT,
  PRIMARY KEY (tenant_id, suppression_id)
);

CREATE TABLE audit_heads (
  tenant_id TEXT PRIMARY KEY REFERENCES tenants (tenant_id),
  seq BIGINT NOT NULL,
  entry_hash TEXT NOT NULL
);

CREATE TABLE audit_log (
  tenant_id TEXT NOT NULL REFERENCES tenants (tenant_id),
  seq BIGINT NOT NULL,
  ts BIGINT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  ip TEXT NOT NULL,
  request_id TEXT NOT NULL,
  outcome TEXT NOT NULL,
  record_count BIGINT NOT NULL,
  decision_hash TEXT,
  detail TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL,
  PRIMARY KEY (tenant_id, seq)
);

CREATE TABLE rate_counters (
  tenant_id TEXT NOT NULL REFERENCES tenants (tenant_id),
  subject TEXT NOT NULL,
  minute BIGINT NOT NULL,
  used BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, subject, minute)
);

CREATE TABLE worker_heartbeats (
  worker_id TEXT PRIMARY KEY,
  beat_at BIGINT NOT NULL
);
