# Controlled rollout

Status: proposed pilot; no product repository or production configuration changes are implied.

1. Inventory each active repository: ownership, visibility, default branch, language, existing AGENTS/CLAUDE, workflows, required statuses and actual rulesets. Exclude archives, duplicates and unrelated repos. Record NOT_CHECKED when unavailable.
2. Map applicable controls to existing evidence. Preserve stricter checks. Do not copy generic RLS into non-database apps or replace existing security gates.
3. First validate the synthetic starter and shared CI in an isolated PR. Independent reviewer checks exact SHA and actual jobs. No self-approval.
4. After approval, opt in from one product repository via a separate PR using a full approved commit SHA in the reusable workflow reference. Verify pricing/runner minutes and access policies. Example caller below; placeholder deliberately not runnable:
```yaml
jobs:
  shared-evidence:
    uses: SBS-Nexus/.github/.github/workflows/secure-evidence.yml@APPROVED_FULL_COMMIT_SHA
    permissions:
      contents: read
```
5. Verify existing product suites, then configure required status checks in GitHub rulesets; require PR review and protect production environment. Do not assume workflow existence enforces it. The shared workflow only checks Git revision/diff and current-tree secrets; add stack-specific SAST/SCA, tests, artifact and runtime controls.
6. Roll out one repository at a time; rollback by reverting the opt-in PR, never by bypassing mandatory security. Follow the cadence matrix and evidence template.
7. Maintain restricted documents for data inventory, data flows, TOM, AVV/subprocessors, retention/deletion, DSFA if needed, AI registry/risk/evaluation/oversight, threat model, backup/restore, incident response. Review after material changes.

Open: dedicated private template repository, organization-level rulesets and product-level enforcement, external/legal review and production validation. No new paid service or live deployment in this pilot.

## Strict shared secret-scan policy

The shared workflow uses built-in scanner rules, ignores inline suppressions and refuses a repository-controlled ignore file. A generated synthetic canary must trigger the dedicated finding exit code, and a clean fixture must pass. Product-specific existing exceptions must be triaged and approved separately before adopting this strict baseline. A scanner failure blocks the gate; it is not evidence that a secret exists. Current-tree scanning is not a full-history baseline, and the shared workflow is not a replacement for existing product SAST/SCA or stricter controls. Protect the workflow definition and pin the approved shared revision; a green check alone is not protection against unauthorized workflow changes.
