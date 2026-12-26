-- Account integrity. Identifiers (IP, device, phone, payout...) arrive raw and are stored only as
-- per-tenant keyed hashes; answer text is reduced to a similarity signature and discarded.
CREATE TABLE account_events (
  tenant_id TEXT NOT NULL REFERENCES tenants (tenant_id),
  event_id TEXT NOT NULL,
  account_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  ts BIGINT NOT NULL,
  received_at BIGINT NOT NULL,
  payload TEXT NOT NULL,
  payload_hash TEXT NOT NULL,
  request_id TEXT NOT NULL,
  PRIMARY KEY (tenant_id, event_id)
);
CREATE INDEX account_events_time ON account_events (tenant_id, account_id, ts);
CREATE INDEX account_events_age ON account_events (tenant_id, ts);

CREATE TABLE account_links (
  tenant_id TEXT NOT NULL REFERENCES tenants (tenant_id),
  signal TEXT NOT NULL,
  value_hash TEXT NOT NULL,
  account_id TEXT NOT NULL,
  ref TEXT NOT NULL,
  first_seen BIGINT NOT NULL,
  last_seen BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, signal, value_hash, account_id)
);
CREATE INDEX account_links_account ON account_links (tenant_id, account_id);
CREATE INDEX account_links_age ON account_links (tenant_id, last_seen);

CREATE TABLE account_queue (
  tenant_id TEXT NOT NULL REFERENCES tenants (tenant_id),
  account_id TEXT NOT NULL,
  due_at BIGINT NOT NULL,
  attempts BIGINT NOT NULL DEFAULT 0,
  request_id TEXT NOT NULL,
  PRIMARY KEY (tenant_id, account_id)
);
CREATE INDEX account_queue_due ON account_queue (due_at);

CREATE TABLE accounts (
  tenant_id TEXT NOT NULL REFERENCES tenants (tenant_id),
  account_id TEXT NOT NULL,
  evaluated_at BIGINT NOT NULL,
  score BIGINT NOT NULL,
  decision_hash TEXT NOT NULL,
  linked TEXT NOT NULL,
  PRIMARY KEY (tenant_id, account_id)
);

CREATE TABLE account_cases (
  tenant_id TEXT NOT NULL REFERENCES tenants (tenant_id),
  case_id TEXT NOT NULL,
  account_id TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('open', 'superseded', 'confirmed', 'dismissed')),
  severity TEXT NOT NULL,
  severity_rank BIGINT NOT NULL,
  score BIGINT NOT NULL,
  material_hash TEXT NOT NULL,
  rule_set_version TEXT NOT NULL,
  rule_set_digest TEXT NOT NULL,
  input_hash TEXT NOT NULL,
  decision_hash TEXT NOT NULL,
  inputs TEXT NOT NULL,
  detail TEXT NOT NULL,
  request_id TEXT NOT NULL,
  reviewed_at BIGINT,
  reviewed_by TEXT,
  review_note TEXT,
  PRIMARY KEY (tenant_id, case_id)
);
CREATE INDEX account_cases_time ON account_cases (tenant_id, created_at, case_id);
CREATE INDEX account_cases_account ON account_cases (tenant_id, account_id, created_at);
