# Secure AI Starter — synthetic reference slice

This is deliberately not a production app or full SaaS template. It contains executable PostgreSQL RLS and membership/document ACL tests and a minimal pure-Python AI policy boundary. No HTTP, real identity provider, storage, network calls, real model, or customer data. Test-only roles and schemas must not be installed in production. No license grant is added here.

```sh
python3 -m unittest discover -s secure-ai-starter -p 'test_*.py' -v
# ONLY after creating a fresh disposable local PostgreSQL service:
SBS_STARTER_ALLOW_DISPOSABLE=1 bash secure-ai-starter/run_disposable_db_tests.sh
```

The runner refuses missing opt-in, fixes the target to 127.0.0.1:5432/starter_test as postgres, disables password prompting and strips inherited libpq environment overrides. This is a guardrail, not proof the local DB is disposable: the operator must provision the isolated test service. Never point raw SQL scripts at production. Both SQL tests run within transactions and roll back.

## Tested database boundaries

- Original RLS test: two synthetic tenants, missing context, own read/write, denied cross-tenant read/update/delete/insert/reassignment, savepoint context reset.
- Membership/ACL test: active tenant membership plus explicit document grant for restricted documents; default deny on missing identity or tenant. Same-tenant user without grant and tenant admin without grant cannot see restricted documents. Inactive and unknown users cannot read documents. Tenant-local composite foreign keys, no runtime mutation/self-grant, metadata isolation and simulated revocation checks. The runtime role is distinct from owner, not superuser or BYPASSRLS.
- Identity and tenant GUCs are only context transport. A real authenticated server must set them after verifying identity/membership, using parameterized SQL. Do not expose arbitrary SQL. No real IAM/SSO, group ACL, write API, connection-pool concurrency, cross-transaction revocation, storage/cache/worker or retrieval integration is proved by these synthetic SQL tests.

The Python policy validates a synthetic server-established principal, rejects cross-tenant or disallowed classification context, blocks unapproved providers/models/tools, and requires approval for side effects. It is not a prompt-injection detector, authentication system, DLP, or proof of a real gateway. No LLM is contacted.

CI runs on the isolated PR: exact integration checkout and tests, explicit runner refusal test, current-tree secret scan in reusable workflow. Database service tag is a test-only moving version; verify/pin a supported digest before adopting as a production reference. Full SAST/SCA/DAST, real API/RAG/ACL, egress, restore, SBOM, artifact attestation and production controls remain separate work.
