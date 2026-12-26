-- Second isolation layer. The application role cannot read or write another tenant's rows even if
-- a query forgets its tenant filter. app.tenant_id is set per transaction by db.py.
DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['idempotency_keys', 'events', 'dead_letters', 'host_buckets', 'baselines',
    'alerts', 'decision_inputs', 'suppressions', 'audit_heads', 'audit_log', 'rate_counters']
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_only ON %I USING (tenant_id = current_setting(''app.tenant_id'', true))
      WITH CHECK (tenant_id = current_setting(''app.tenant_id'', true))', t);
  END LOOP;
  -- Key lookup and queue claiming happen before a tenant is known. No telemetry lives in these.
  FOREACH t IN ARRAY ARRAY['tenants', 'api_keys', 'host_queue']
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_or_system ON %I
      USING (tenant_id = current_setting(''app.tenant_id'', true) OR current_setting(''app.system'', true) = ''on'')
      WITH CHECK (tenant_id = current_setting(''app.tenant_id'', true) OR current_setting(''app.system'', true) = ''on'')', t);
  END LOOP;
END $$;

CREATE FUNCTION audit_log_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'audit_log is append-only'; END $$;
CREATE TRIGGER audit_log_no_change BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_log_append_only();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION audit_log_append_only();

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'layerwatch_app') THEN
    CREATE ROLE layerwatch_app NOLOGIN;
  END IF;
END $$;
GRANT USAGE ON SCHEMA public TO layerwatch_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO layerwatch_app;
REVOKE UPDATE, DELETE ON audit_log FROM layerwatch_app;
REVOKE INSERT, UPDATE, DELETE ON schema_migrations FROM layerwatch_app;
