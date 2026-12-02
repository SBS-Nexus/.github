-- Disposable PostgreSQL database only. Synthetic proof, not a production migration.
BEGIN;
CREATE ROLE sbs_test_owner NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE sbs_test_runtime NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE SCHEMA sbs_test AUTHORIZATION sbs_test_owner;
SET ROLE sbs_test_owner;
CREATE TABLE sbs_test.documents (
    tenant_id uuid NOT NULL,
    id integer NOT NULL,
    body text NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
INSERT INTO sbs_test.documents VALUES
 ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 1, 'A synthetic'),
 ('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 1, 'B synthetic');
ALTER TABLE sbs_test.documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE sbs_test.documents FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON sbs_test.documents
 FOR ALL TO sbs_test_runtime
 USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
 WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
GRANT USAGE ON SCHEMA sbs_test TO sbs_test_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON sbs_test.documents TO sbs_test_runtime;
RESET ROLE;
SET ROLE sbs_test_runtime;
DO $$
BEGIN
 IF (SELECT count(*) FROM sbs_test.documents) <> 0 THEN
   RAISE EXCEPTION 'missing tenant leaked rows';
 END IF;
END $$;
SAVEPOINT tenant_a;
SELECT set_config('app.tenant_id', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', true);
DO $$
DECLARE n integer;
BEGIN
 IF (SELECT count(*) FROM sbs_test.documents) <> 1 OR
    NOT EXISTS (SELECT 1 FROM sbs_test.documents WHERE body='A synthetic') THEN
   RAISE EXCEPTION 'tenant A read boundary failed';
 END IF;
 UPDATE sbs_test.documents SET body='changed' WHERE tenant_id='bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
 GET DIAGNOSTICS n = ROW_COUNT;
 IF n <> 0 THEN RAISE EXCEPTION 'foreign update'; END IF;
 DELETE FROM sbs_test.documents WHERE tenant_id='bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
 GET DIAGNOSTICS n = ROW_COUNT;
 IF n <> 0 THEN RAISE EXCEPTION 'foreign delete'; END IF;
 BEGIN
   INSERT INTO sbs_test.documents VALUES ('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 2, 'foreign insert');
   RAISE EXCEPTION 'foreign insert allowed';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 BEGIN
   UPDATE sbs_test.documents SET tenant_id='bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', id=2
    WHERE tenant_id='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
   RAISE EXCEPTION 'foreign reassignment allowed';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 INSERT INTO sbs_test.documents VALUES ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 2, 'own insert');
 IF (SELECT count(*) FROM sbs_test.documents) <> 2 THEN RAISE EXCEPTION 'own insert failed'; END IF;
END $$;
ROLLBACK TO SAVEPOINT tenant_a;
DO $$
BEGIN
 IF (SELECT count(*) FROM sbs_test.documents) <> 0 THEN RAISE EXCEPTION 'context not cleared'; END IF;
END $$;
SELECT set_config('app.tenant_id', 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', true);
DO $$
BEGIN
 IF (SELECT count(*) FROM sbs_test.documents) <> 1 OR
    NOT EXISTS (SELECT 1 FROM sbs_test.documents WHERE body='B synthetic') THEN
   RAISE EXCEPTION 'tenant B read boundary failed';
 END IF;
END $$;
RESET ROLE;
ROLLBACK;
\echo 'PASS: synthetic RLS boundaries and context reset'
