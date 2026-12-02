-- Synthetic disposable DB only. Read-only document authorization reference.
-- A trusted application must establish identity; GUCs are not authentication.
BEGIN;
CREATE ROLE sbs_acl_owner NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
CREATE ROLE sbs_acl_runtime NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
CREATE SCHEMA sbs_acl AUTHORIZATION sbs_acl_owner;
SET ROLE sbs_acl_owner;
CREATE TABLE sbs_acl.memberships (
  tenant_id text NOT NULL,
  user_id text NOT NULL,
  role text NOT NULL CHECK (role IN ('viewer', 'reviewer', 'admin')),
  active boolean NOT NULL,
  PRIMARY KEY (tenant_id, user_id)
);
CREATE TABLE sbs_acl.documents (
  tenant_id text NOT NULL,
  id integer NOT NULL,
  visibility text NOT NULL CHECK (visibility IN ('tenant', 'restricted')),
  body text NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE TABLE sbs_acl.document_grants (
  tenant_id text NOT NULL,
  document_id integer NOT NULL,
  user_id text NOT NULL,
  PRIMARY KEY (tenant_id, document_id, user_id),
  FOREIGN KEY (tenant_id, document_id) REFERENCES sbs_acl.documents (tenant_id, id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES sbs_acl.memberships (tenant_id, user_id)
);
INSERT INTO sbs_acl.memberships VALUES
 ('A','alice','reviewer',true), ('A','bob','viewer',true),
 ('A','carol','admin',true), ('A','dan','viewer',false),
 ('B','bob','viewer',true);
INSERT INTO sbs_acl.documents VALUES
 ('A',1,'tenant','A public to members'), ('A',2,'restricted','A restricted'),
 ('B',1,'tenant','B public to members'), ('B',2,'restricted','B restricted');
INSERT INTO sbs_acl.document_grants VALUES ('A',2,'alice'), ('B',2,'bob'), ('A',2,'dan');
DO $$
BEGIN
 BEGIN
   INSERT INTO sbs_acl.document_grants VALUES ('B',2,'alice');
   RAISE EXCEPTION 'cross-tenant grant accepted';
 EXCEPTION WHEN foreign_key_violation THEN NULL;
 END;
 RAISE NOTICE 'ACL_OK: tenant-aware foreign keys';
END $$;

ALTER TABLE sbs_acl.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE sbs_acl.memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY own_active_membership ON sbs_acl.memberships FOR SELECT TO sbs_acl_runtime
 USING (active
    AND tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND user_id = NULLIF(current_setting('app.user_id', true), ''));

ALTER TABLE sbs_acl.document_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE sbs_acl.document_grants FORCE ROW LEVEL SECURITY;
CREATE POLICY own_document_grant ON sbs_acl.document_grants FOR SELECT TO sbs_acl_runtime
 USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND user_id = NULLIF(current_setting('app.user_id', true), '')
    AND EXISTS (SELECT 1 FROM sbs_acl.memberships AS m
      WHERE m.tenant_id = document_grants.tenant_id AND m.user_id = document_grants.user_id));

ALTER TABLE sbs_acl.documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE sbs_acl.documents FORCE ROW LEVEL SECURITY;
CREATE POLICY authorized_documents ON sbs_acl.documents FOR SELECT TO sbs_acl_runtime
 USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND EXISTS (SELECT 1 FROM sbs_acl.memberships AS m WHERE m.tenant_id = documents.tenant_id)
    AND (visibility = 'tenant' OR EXISTS (
      SELECT 1 FROM sbs_acl.document_grants AS g
      WHERE g.tenant_id = documents.tenant_id AND g.document_id = documents.id
        AND g.user_id = NULLIF(current_setting('app.user_id', true), '')
    )));

-- Runtime has no mutation grants. Admin is a tenant-local label, not a bypass.
GRANT USAGE ON SCHEMA sbs_acl TO sbs_acl_runtime;
GRANT SELECT ON sbs_acl.memberships, sbs_acl.documents, sbs_acl.document_grants TO sbs_acl_runtime;
CREATE FUNCTION sbs_acl.assert_visible(expected text[], label text) RETURNS void
 LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, sbs_acl AS $$
BEGIN
 IF COALESCE((SELECT array_agg(body ORDER BY body) FROM sbs_acl.documents), ARRAY[]::text[])
       IS DISTINCT FROM expected THEN
   RAISE EXCEPTION 'ACL_FAIL: %', label;
 END IF;
 RAISE NOTICE 'ACL_OK: %', label;
END $$;
REVOKE ALL ON FUNCTION sbs_acl.assert_visible(text[],text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sbs_acl.assert_visible(text[],text) TO sbs_acl_runtime;

RESET ROLE;
SET ROLE sbs_acl_runtime;
DO $$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname=current_user AND NOT rolsuper
   AND NOT rolbypassrls AND NOT rolcreaterole AND NOT rolcreatedb) OR
   EXISTS (SELECT 1 FROM pg_class WHERE relnamespace='sbs_acl'::regnamespace
     AND relowner=(SELECT oid FROM pg_roles WHERE rolname=current_user)) THEN
   RAISE EXCEPTION 'unsafe runtime role';
 END IF;
 RAISE NOTICE 'ACL_OK: restricted non-owner runtime';
END $$;
SELECT sbs_acl.assert_visible(ARRAY[]::text[], 'missing context');
SAVEPOINT context_reset;
SELECT set_config('app.tenant_id','A',true);
SELECT sbs_acl.assert_visible(ARRAY[]::text[], 'missing actor');
SELECT set_config('app.user_id','alice',true);
SELECT sbs_acl.assert_visible(ARRAY['A public to members','A restricted'], 'authorized explicit grant');
SELECT set_config('app.user_id','bob',true);
SELECT sbs_acl.assert_visible(ARRAY['A public to members'], 'same tenant, no grant');
DO $$
BEGIN
 IF (SELECT count(*) FROM sbs_acl.memberships) <> 1 OR
    (SELECT count(*) FROM sbs_acl.document_grants) <> 0 THEN
   RAISE EXCEPTION 'membership or grant metadata leaked';
 END IF;
 BEGIN
   UPDATE sbs_acl.memberships SET role='admin';
   RAISE EXCEPTION 'membership mutation allowed';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 BEGIN
   INSERT INTO sbs_acl.document_grants VALUES ('A',2,'bob');
   RAISE EXCEPTION 'self-grant allowed';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 BEGIN
   UPDATE sbs_acl.documents SET body='changed';
   RAISE EXCEPTION 'document mutation allowed';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 RAISE NOTICE 'ACL_OK: metadata isolation and denied self-escalation';
END $$;
SELECT set_config('app.user_id','carol',true);
SELECT sbs_acl.assert_visible(ARRAY['A public to members'], 'tenant admin has no implicit document grant');
SELECT set_config('app.user_id','dan',true);
SELECT sbs_acl.assert_visible(ARRAY[]::text[], 'inactive membership even with grant');
SELECT set_config('app.user_id','unknown',true);
SELECT sbs_acl.assert_visible(ARRAY[]::text[], 'unknown member');
SELECT set_config('app.tenant_id','B',true);
SELECT set_config('app.user_id','alice',true);
SELECT sbs_acl.assert_visible(ARRAY[]::text[], 'foreign tenant membership missing');
SELECT set_config('app.user_id','bob',true);
SELECT sbs_acl.assert_visible(ARRAY['B public to members','B restricted'], 'authorized second tenant');
SELECT set_config('app.tenant_id','',true);
SELECT sbs_acl.assert_visible(ARRAY[]::text[], 'missing tenant with actor');
ROLLBACK TO SAVEPOINT context_reset;
SELECT sbs_acl.assert_visible(ARRAY[]::text[], 'savepoint context reset');

-- Simulated privileged membership / grant revocation, not a concurrent session test.
RESET ROLE;
DELETE FROM sbs_acl.document_grants WHERE tenant_id='A' AND document_id=2 AND user_id='alice';
SET ROLE sbs_acl_runtime;
SELECT set_config('app.tenant_id','A',true);
SELECT set_config('app.user_id','alice',true);
SELECT sbs_acl.assert_visible(ARRAY['A public to members'], 'grant revoked');
RESET ROLE;
UPDATE sbs_acl.memberships SET active=false WHERE tenant_id='A' AND user_id='alice';
SET ROLE sbs_acl_runtime;
SELECT sbs_acl.assert_visible(ARRAY[]::text[], 'membership revoked');
RESET ROLE;
ROLLBACK;
\echo 'PASS: synthetic membership and document ACL boundaries'
