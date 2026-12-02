# Secure AI Starter — synthetic reference slice

This is deliberately not a production app or full SaaS template. It contains executable PostgreSQL RLS negative tests and a minimal pure-Python AI policy boundary with tests. No HTTP, real identity provider, storage, network calls, real model, or customer data. Test-only roles and schema must not be installed in production. No license grant is added here.

```sh
python3 -m unittest discover -s secure-ai-starter -p 'test_*.py' -v
# ONLY against a fresh disposable local PostgreSQL database:
psql -X -v ON_ERROR_STOP=1 -d "$DISPOSABLE_DATABASE_URL" -f secure-ai-starter/rls_test.sql
```

The SQL test runs within a transaction and rolls back. It requires a disposable administrative database session. Tests: two synthetic tenants, missing context, allowed own read/write, denied cross-tenant read/update/insert and transaction-context reuse. An app runtime role is distinct from owner; no SUPERUSER/BYPASSRLS. Do not expose arbitrary SQL; membership must be verified by a real server before context is set. Within-tenant ACLs, tenant-aware foreign keys, storage and worker isolation must be implemented for a real app.

The Python policy validates a synthetic server-established principal, rejects cross-tenant or disallowed classification context, blocks unapproved providers/models/tools, and requires approval for side effects. It is not a prompt-injection detector, authentication system, DLP, or proof of a real gateway. No LLM is contacted.

CI runs on the isolated PR: exact integration checkout and tests; current-tree secret scan in reusable workflow. Database service tag is a test-only moving version; verify/pin a supported digest before adopting as a production reference. Full SAST/SCA/DAST, real API/RAG/ACL, egress, restore, SBOM, artifact attestation and production controls remain separate work.
