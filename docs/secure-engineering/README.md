# SBS Secure Engineering – reference baseline v1.0

Proposed, risk-based engineering standard for new and existing SaaS products. Not a compliance certificate, product release approval, or evidence that these controls are already active. Public reference contains synthetic examples only. Product-specific requirements and confidential evidence remain in the respective restricted repositories.

## Architecture
Client → TLS / rate limits → frontend → identity (OIDC, MFA for privileged users) → server API authorization → PostgreSQL RLS / private storage / authorized RAG → AI policy gateway → approved model → validated output → human oversight where required. Defense in depth: no implicit trust, least privilege, encrypted transport/storage, isolated environments, private networks, secrets/KMS, backup/restore, monitoring and incident response.

- Tenant ID from verified membership, never a request parameter alone. Runtime DB role is not owner, superuser or BYPASSRLS. Set transaction-local context, test missing context, connection reuse and foreign references. RLS is not a defense against arbitrary SQL execution as the runtime role. Apply document ACLs within each tenant.
- Tenant boundaries also cover object storage, signed URLs, vector search, embeddings, caches, queues, workers, exports, logs and backups. Parser sandbox, limits, malware controls; treat imported content as untrusted.
- AI gateway: authorized retrieval, purpose/data minimization, redaction where appropriate, provider and model allowlist, cost limits, egress, typed output validation. Enforce tool authorization independently of the LLM. Human approval for consequential operations. Model/prompt/retrieval/tool changes trigger evaluation.
- Privacy: inventory all processors and regions including support, CDN, inference/embedding, telemetry and email. EU-first preference is not a legal guarantee. Pseudonymized data remains personal data. Verify contracts, transfers, training/retention, deletion across stores and restore handling.
- AI governance: intended purpose, provider/deployer role, risk assessment, registry of models and versions, evaluation, transparency, AI literacy, oversight, incidents and change control.

## Controls and cadence
Priority is separate from finding severity; an enterprise-only control may reveal a critical blocker. Applicable mandatory checks must pass. N/A requires a written justification; NOT_RUN is not PASS.

| Control | PR | Periodic | Release |
|---|---|---|---|
| Format, lint, typecheck, unit, integration | required | expanded where useful | required |
| Secrets, SAST, SCA | required | full/history and new advisories | required |
| AuthN/AuthZ/RLS/tenant negative tests | required if applicable | expanded | required |
| AI security and evaluation | core | expanded | full risk-based suite |
| E2E and regression | core | full | full |
| DAST (authorized isolated staging) | on relevant changes | periodic | web attack surface |
| Container/IaC | relevant changes | periodic | applicable |
| Backup/restore, rollback, incident drill | relevant changes | periodic | evidence |
| Load, abuse/cost, failure/egress | core or changes | expanded | risk-based |
| SHA, independent review | required | — | required |
| SBOM, artifact digest and provenance | risk-based | — | required where applicable |
| Runtime smoke, monitoring | preview if available | ongoing | staging + post-deploy |

P0: secret exposure, injection, unsafe authorization, tenant escape, API/upload/AI policy violations and unsafe configuration. P1: deployment security, restore, rollback, telemetry/redaction, incident handling, vulnerability management. P2/P3: independent penetration testing, fuzzing, mutation testing, signing, SLSA, WAF/SIEM, red teaming, reproducible builds, ISO 27001 / SOC 2 (not tests). Risk can move controls into mandatory scope.

## Delivery and evidence
CI means automated integration checks, not a guarantee of security. Use protected branches, PRs, required statuses, stale review dismissal, up-to-date base or merge queue, no force push, least privilege tokens, MFA, full-SHA Action pins, no privileged untrusted PR checkout, OIDC deployment credentials and separate production approval. Features depend on plan and repository; verify settings separately.

1. Requirements + threat model + expected base; implement on isolated branch.
2. CI checks and negative tests; independent reviewer inspects complete PR diff and integration tree, actual test checkout, statuses, skipped checks and run IDs.
3. Fix findings, rerun affected gates and bind approval to new SHA. Human authorizes merge; staging verifies artifact and runtime. Human authorizes production; smoke/monitor and rollback plan.
4. Commit SHA identifies commit; tree SHA identifies tracked files; artifact digest identifies build output. A synthetic PR merge is not a merge to main. Base/head drift or mismatched evidence means HOLD. Same tree is not proof of same artifact.

No security evidence – no release. No verified SHA – no merge. No independent review – no approval.

## Germany / EU
GDPR Arts. 5/6/9, 13–22, 25, 28, 30, 32–35, 44ff: lawful processing, notices/rights, privacy by design, processor contracts, records, risk-appropriate controls and tests, incidents, DPIA when applicable, transfers. AI Act: classify role and use, prohibited practices, AI literacy Art. 4, transparency Art. 50, high-risk Arts. 9–15 plus applicable obligations. Check CRA, BDSG, TDDDG §25, NIS2/DORA/sector scope as applicable. Verify current consolidated rules and dates before release. Architecture alone cannot establish legal compliance.

## References
- https://owasp.org/www-project-application-security-verification-standard/
- https://genai.owasp.org/llm-top-10/
- https://www.postgresql.org/docs/current/ddl-rowsecurity.html
- https://docs.github.com/en/actions/reference/security/secure-use
- https://csrc.nist.gov/projects/ssdf
- https://slsa.dev/
- https://www.bsi.bund.de/
- https://www.nist.gov/itl/ai-risk-management-framework
- https://eur-lex.europa.eu/eli/reg/2016/679/oj
- https://eur-lex.europa.eu/eli/reg/2024/1689/oj
- https://eur-lex.europa.eu/eli/reg/2024/2847/oj
- https://www.gesetze-im-internet.de/ttdsg/__25.html

See [release evidence](RELEASE_EVIDENCE.md), [review mandate](REVIEW_MANDATE.md), [rollout](ROLLOUT.md) and [synthetic starter](../../secure-ai-starter/README.md).
