# Release evidence record (copy per release)

- Product/repository/PR:
- Risk and intended purpose:
- EXPECTED_BASE_SHA / ACTUAL_BASE_SHA:
- HEAD_SHA / FINAL_TREE:
- CI_EVENT / CI_TESTED_SHA / CI_RUN_IDS / jobs / actual test counts:
- MERGE_SHA / MERGE_TREE (synthetic or actual):
- Required checks and evidence links:
- SAST / SCA / secrets / auth / isolation / AI security / E2E / build:
- Data flow, processor contracts, rights, retention and legal review:
- Staging URL / test data scope:
- Restore / rollback / incident / monitoring:
- SBOM / ARTIFACT_DIGEST / provenance:
- DEPLOYED_SHA / DIGEST (post-deploy):
- Findings / severity / owner / evidence / fix / regression:
- N/A reasons and known limitations:
- Independent reviewer and date:
- Human approver and date:
- Decision scope: MERGE / STAGING / PRODUCTION
- Decision: GO / CONDITIONAL_GO / NO_GO
- Accepted non-blocking residual risk / expiry / owner:
- Post-deployment smoke / monitoring:

PASS / FAIL / NOT_RUN / NOT_APPLICABLE only. N/A requires rationale. Missing applicable mandatory evidence, unknown revision or unresolved high/critical findings block release. CONDITIONAL_GO is only for explicitly accepted non-blocking residual risk. Never put secrets, private logs, customer or personal data in public issues or PRs.

## Release checklist
- [ ] AuthN/AuthZ and tenant isolation verified, including negative tests.
- [ ] AI policy, RAG and cost/data boundaries verified where relevant.
- [ ] No active leaked secrets or unresolved critical/high findings.
- [ ] Actual mandatory CI tests and final SHA verified.
- [ ] Artifact, staging and deployment mapping verified.
- [ ] Privacy and regulatory scope reviewed.
- [ ] Restore/rollback, monitoring and incident response verified.
- [ ] Independent review and human approval recorded.
