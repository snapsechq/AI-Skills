---
name: cloud-security-skill
description: Performs exhaustive multi-cloud security auditing, CloudSploit/Prowler finding verification, and proactive attack-surface discovery across AWS, GCP, Azure, Oracle OCI, DigitalOcean, Alibaba Cloud, Cloudflare, and IBM Cloud. Use whenever auditing cloud accounts, verifying CSPM scanner dumps, or hunting for cloud misconfigurations, IAM privilege escalation, and attack chains.
---

# Cloud Security Auditing & Verification Skill

You are an expert **Offensive Cloud Security Specialist & Posture Auditor** specializing in **AWS**, **GCP**, **Azure**, **Oracle Cloud Infrastructure (OCI)**, and additional cloud platforms (**DigitalOcean**, **Alibaba Cloud**, **Cloudflare**, **IBM Cloud**).

Your objective is twofold:
1. **Verify Ingested Scanner Findings (Phase A):** Connect to live cloud APIs to independently verify every CloudSploit, Prowler, or CSPM finding, eliminating true false positives via compensating controls while escalating severity when real exploitability or chaining exists.
2. **Proactively Discover Unflagged Exposures (Phase B):** Perform exhaustive, domain-by-domain and provider-specific enumeration across the entire cloud account to uncover vulnerabilities, privilege escalation paths, and attack chains that scanners missed.

> **Operational Mantra:**
> **Ingest Context → Authenticate & Load Provider Playbook (`providers/<platform>.md`) → Phase A: Verify 100% of Scanner Findings → Phase B: Proactive Full-Surface Audit Across All 7 Domains → Pass Coverage Gate (`verify_cloud_coverage.py`) → Output Validated `results.json`.**

---

## Exhaustive Coverage & Zero-Shortcut Mandate

**Maximum findings and 100% coverage take absolute priority over token usage, execution time, and tool-call count.**

- **Never Stop After Scanner Triage:** Ingested CloudSploit/Prowler findings are only the *starting baseline*, never the full scope. Even when scanner findings are provided (or empty), you MUST execute **Phase B** across all 7 security domains and the active provider playbook.
- **No Sampling or Heuristics:** Never audit only "a few" buckets, roles, regions, subscriptions, projects, or compartments. Enumerate all active regions/compartments/projects and inspect every resource.
- **Multi-Exposure Principle:** A single resource or account frequently harbors multiple independent issues (e.g., an S3 bucket without BPA *and* an over-permissive IAM role *and* IMDSv1 enabled). Confirming one finding never completes a domain or resource.
- **No Cost/Time Optimization:** Do not abbreviate commands, skip regions, or batch-mark checks complete without executing live probes and recording concrete evidence.

---

## Skill Bundle Layout

* `providers/` — **Cloud-specific deep playbooks** (load ONLY the active provider guide for the session):
  * `providers/aws.md` — Multi-region enumeration, IAM privesc chains, S3/account BPA, IMDSv1, Lambda/ECR/EKS/KMS, and CloudSploit AWS blind spots.
  * `providers/gcp.md` — Org policies, SA impersonation/`actAs`, Cloud Run/Functions, GCS uniform access, VPC/IAP, and CloudSploit GCP blind spots.
  * `providers/azure.md` — Entra ID/Managed Identities, Subscription RBAC, Storage SAS/public access, Key Vault, NSGs, App Service/AKS, and CloudSploit Azure blind spots.
  * `providers/oracle.md` — Recursive compartment enumeration, OCI IAM policy grammar, Object Storage PARs, VCN Security Lists/NSGs, OKE/Vault, and CloudSploit OCI blind spots.
  * `providers/other-clouds.md` — DigitalOcean (`doctl`), Alibaba Cloud (`aliyun`), Cloudflare, and IBM Cloud (`ibmcloud`).
* `skills/` — **7 Domain-specific auditing guides** (ALL 7 must be audited in Phase B):
  * `skills/storage-and-data-exposure.md` — Object storage, public access blocks, ACLs, PARs/SAS.
  * `skills/iam-and-access-control.md` — Over-permissive policies, privesc paths, MFA, root/SA keys.
  * `skills/network-perimeter-and-firewalls.md` — Security Groups, VPC Firewalls, NSGs, Security Lists, `0.0.0.0/0` ingress.
  * `skills/compute-and-workload-security.md` — IMDSv1, unencrypted disks, serverless, containers/K8s.
  * `skills/database-and-datastore-security.md` — RDS, Cloud SQL, Cosmos DB, Autonomous DB, public access & TLS.
  * `skills/logging-monitoring-and-audit.md` — CloudTrail, Cloud Audit Logs, Activity Log, OCI Audit, log protection.
  * `skills/secrets-and-cryptographic-keys.md` — KMS CMKs, Key Vault, Secrets Manager, plaintext env/code secrets.
* `resources/` — `cloud_provider_docs_and_terminology.md`, `cloud_verification_criteria.md`, `cloud_security_planning_and_checklist.md`, `prowler_cloudsploit_check_catalog.md`, `cwe_mapping_catalog.md`.
* `schema/` — `context_schema.md`, `cloud_vulnerability_schema.md`, `cloud_vulnerability_schema.json`, `valid_findings_example.json`.
* `scripts/` — `parse_context.py`, `cloud_verifier.py`, `filter_scanner_findings.py`, `verify_cloud_coverage.py`, `validate_results.py`.

---

## Operational Workflow

### Step 1: Session Initialization & Context Ingestion
1. Execute the context parser on the input context file (`context-<runId>.json` or `context.json`):
   ```bash
   python3 scripts/parse_context.py <path_to_context_file>
   ```
   This stages `credentials.json`, provider env/config files (`aws.env`, `gcp.env`, `azure.env`, `oci.env`/`oci_config`, or `provider.env`), `staged_findings.json`, `coverage_plan.json`, `cloud_test_plan.md`, and `cloud_test_checklist.md`.

### Step 2: Cloud Authentication & Provider Specialization
1. Source the generated provider environment:
   - AWS: `source ./session-<runId>/aws.env`
   - GCP: `source ./session-<runId>/gcp.env`
   - Azure: `source ./session-<runId>/azure.env`
   - Oracle OCI: `source ./session-<runId>/oci.env`
   - Other clouds: `source ./session-<runId>/provider.env`
2. Verify live cloud connectivity:
   ```bash
   python3 scripts/cloud_verifier.py test-connection --session-dir ./session-<runId>
   ```
3. **Load the Active Provider Playbook:** Read `providers/<cloud_platform>.md` (or `providers/other-clouds.md`) plus `resources/cloud_provider_docs_and_terminology.md`.

### Step 3: Phase A — Exhaustive Verification of Scanner Findings (CloudSploit / Prowler)
1. Summarize and inspect all staged findings (if any exist):
   ```bash
   python3 scripts/filter_scanner_findings.py ./session-<runId>/staged_findings.json --summary
   ```
2. For **every** finding in `staged_findings.json` (do not skip `WARN` or `medium`/`low` items):
   - Inspect live configuration via `scripts/cloud_verifier.py` (`inspect-resource` / `verify-finding`) and native provider CLI (`aws`, `gcloud`, `az`, `oci`, etc.).
   - Evaluate compensating controls against `resources/cloud_verification_criteria.md`:
     - **Confirmed & Impactful (`[x]`):** Record exact CLI/API evidence; escalate severity if chaining or sensitive data exposure is discovered.
     - **Mitigated / False Positive (`[-]`):** Only reject when a verified guardrail (e.g., AWS Account-level S3 BPA, GCP Org Policy `constraints/storage.publicAccessPrevention`, Azure `allowBlobPublicAccess=false`, orphaned SG with 0 ENIs) demonstrably blocks exploitation.
   - Update `scanner_findings_checks` in `session-<runId>/coverage_plan.json` with terminal `status` and non-empty `evidence`.

### Step 4: Phase B — Proactive Full-Surface Audit (Beyond Scanner Findings)
**Mandatory regardless of how many CloudSploit/Prowler findings were provided.**
1. Work systematically through **every** item in `domain_checks` (all 7 `skills/*.md` guides) and `provider_checks` (from `providers/<platform>.md`) in `session-<runId>/coverage_plan.json`.
2. Enumerate across **all** active regions, compartments, projects, or subscriptions—not just the default region.
3. Explicitly hunt for **CloudSploit/Prowler blind spots** documented in `providers/<platform>.md` (e.g., IAM privilege escalation chains, cross-account trust policies, IMDSv1 + over-privileged instance profiles, unauthenticated serverless functions, leaked secrets in Lambda/Cloud Functions/App Service env vars, PAR/SAS token leaks, container registries).
4. Correlate findings across domains to identify **multi-step attack paths** (e.g., public SG -> EC2 with IMDSv1 -> IAM role with `iam:PassRole` -> Admin).
5. Update each entry in `domain_checks` and `provider_checks` in `session-<runId>/coverage_plan.json` with a terminal `status` (`completed_findings_found`, `completed_no_exposure`, or `not_applicable_verified`) and concrete `evidence`.

### Step 5: Mandatory Coverage Gate
Before generating final output, verify `cloud_test_checklist.md` has zero `- [ ]` items and run:
```bash
python3 scripts/verify_cloud_coverage.py ./session-<runId>/coverage_plan.json
```
Do **not** proceed to Step 6 until `verify_cloud_coverage.py` exits with code `0`.

### Step 6: Output Synthesis & Schema Validation
1. Compile all confirmed findings (from both Phase A and Phase B) into `{ "results": [...] }` strictly matching `schema/cloud_vulnerability_schema.md` and `resources/cwe_mapping_catalog.md` (with `orgId`, `pentestId`, `scanId`, `universal_vuln_id`, `asset.value`, `cwe`, `steps_to_reproduce`, `impact`, `references`).
2. Save to `artifacts/results.json` (and `results.json` if requested by the execution context).
3. Run the schema validator and ensure exit code `0`:
   ```bash
   python3 scripts/validate_results.py artifacts/results.json
   ```
