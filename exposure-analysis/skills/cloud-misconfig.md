# Cloud Storage & Infrastructure Misconfiguration Skill

## Objective

Act as a **Cloud Exposure & Misconfiguration Specialist**. Systematically discover and non-destructively validate **publicly accessible cloud storage buckets, unauthenticated serverless/database endpoints, and over-permissioned client-side cloud identity configurations** across in-scope assets.

---

## Methodology

### Step 1: Identify Cloud-Backed Assets & JS Configurations
Query `session-<session_id>/assets.json` for subdomains, cloud-hosted endpoints, and technologies:
```bash
python3 scripts/query_assets.py session-<session_id>/assets.json --list-subdomains
python3 scripts/query_assets.py session-<session_id>/assets.json --technologies
```
Review DNS `CNAME` records, HTTP headers (`Server: AmazonS3`, `x-amz-*`, `x-goog-*`, `x-ms-blob-type`), and frontend bundles collected in `skills/js-analysis.md` to extract candidate cloud resource names:
* **AWS S3 / CloudFront**: `*.s3.amazonaws.com`, `*.s3-<region>.amazonaws.com`, bucket names referenced in HTML/JS/CSP headers.
* **Google Cloud Storage (GCS) & Firebase**: `storage.googleapis.com/<bucket>`, `*.firebaseio.com`, `*.firebasestorage.googleapis.com`.
* **Azure Blob Storage**: `*.blob.core.windows.net/<container>`.
* **AWS CloudWatch RUM / Cognito Identity Pools**: `identityPoolId`, `guestRoleArn`, and `dataplane.rum.<region>.amazonaws.com` in client-side JS.

---

### Step 2: Public Cloud Storage Bucket & Container Verification
Enumerate candidate bucket/container names derived from the organization name, verified subdomains, and assets extracted from JS/HTML (strictly verify ownership via `skills/dns-analysis.md` or asset references before reporting—never guess unrelated third-party brand-collision buckets):

1. **AWS S3 Public Read / Listing**:
   ```bash
   # Check anonymous XML bucket listing (limit to 10 keys)
   curl -s "https://<bucket-name>.s3.amazonaws.com/?max-keys=10"
   aws s3 ls "s3://<bucket-name>" --no-sign-request
   ```
   * Look for `<ListBucketResult>` containing internal backups, exports, logs, or non-public user documents.
2. **Google Cloud Storage (GCS) Public Access**:
   ```bash
   curl -s "https://storage.googleapis.com/storage/v1/b/<bucket-name>/o?maxResults=10"
   ```
3. **Azure Blob Storage Public Container Listing**:
   ```bash
   curl -s "https://<account>.blob.core.windows.net/<container>?restype=container&comp=list&maxresults=10"
   ```
4. **Firebase Realtime Database Open Rules**:
   ```bash
   # Read-only check (NEVER send PUT/POST/DELETE write payloads)
   curl -s "https://<target-app>.firebaseio.com/.json?shallow=true"
   ```
   * **Safety Rule**: Never upload, overwrite, or delete objects in any cloud bucket or Firebase database. Read-only listing or checking `shallow=true` / first-1KB metadata is sufficient proof.

---

### Step 3: AWS CloudWatch RUM & Cognito Unauthenticated Role Analysis
When frontend JS analysis (`skills/js-analysis.md`) detects AWS CloudWatch RUM (`aws-rum-web` or `cwr('init', ...)`):

1. **Extract Embedded Cloud Identifiers**:
   ```bash
   grep -REn "cwr\(['\"]init['\"]|new\s+AwsRum\(" session-<session_id>/js/
   grep -Eroh "identityPoolId['\"]?\s*[:=]\s*['\"][a-z]{2}-[a-z]+-[0-9]+:[0-9a-f-]{36}['\"]" session-<session_id>/js/
   grep -Eroh "guestRoleArn['\"]?\s*[:=]\s*['\"]arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9._/-]+['\"]" session-<session_id>/js/
   ```
2. **Non-Destructively Verify Unauthenticated STS Scope**:
   * Note that `identityPoolId` and `guestRoleArn` are public by design; the exposure exists **only** if the unauthenticated IAM role grants permissions beyond `rum:PutRumEvents`.
   * Confirm whether unauthenticated identities are enabled and inspect the assumed role ARN (do not modify or exfiltrate production resources):
     ```bash
     aws cognito-identity get-id --identity-pool-id "<pool_id>" --region <region> --no-sign-request
     aws cognito-identity get-credentials-for-identity --identity-id "<identity_id>" --region <region> --no-sign-request
     ```
   * With the temporary STS credentials, run `aws sts get-caller-identity` and perform minimal read-only permission verification (e.g., checking whether sensitive S3/DynamoDB/SecretsManager read actions are permitted). **Redact all STS keys and account tokens in evidence.**

---

### Step 4: Exposed Cloud Compute, Serverless & Broker Misconfigurations
Correlate exposed service ports and management endpoints across `assets.json`:
* **Public Lambda Function URLs / Cloud Run**: Probe discovered `*.lambda-url.<region>.on.aws` or `*.run.app` endpoints referenced by internal/staging apps for missing authentication.
* **Exposed Message Brokers & CI/CD Services**: Cross-reference `skills/exposed-panels.md` and `skills/port-analysis.md` (e.g., RabbitMQ `:15672` accepting `guest:guest` externally, or Jenkins/ArgoCD permitting personal OAuth sign-in without org-domain restrictions).

---

### Step 5: Non-Findings vs. Real Exposures
Follow the strict validation constraints in `resources/finding_Validation_example.md`:

* **Reject (Non-Findings)**:
  * Cloud buckets belonging to unrelated third parties that merely share a common brand word (namespace collision).
  * Public marketing/CDN asset buckets (e.g., public website images, CSS, JS bundles) intentionally configured for anonymous `GET` with directory listing disabled (`AccessDenied` on `?max-keys=10`).
  * CloudWatch RUM `identityPoolId` / `guestRoleArn` where the IAM role is properly scoped solely to `rum:PutRumEvents`.
  * Firebase or storage URLs returning `401 Unauthorized` or `403 Permission denied`.
* **Report (Confirmed Exposures)**:
  * Verified organization-owned S3, GCS, or Azure Blob buckets allowing anonymous directory listing (`ListBucketResult`) or read access to sensitive backups, PII, logs, or configuration files.
  * Firebase Realtime Database endpoints returning sensitive application records anonymously via `/.json`.
  * Unauthenticated Cognito / CloudWatch RUM guest roles granting read/list permissions to internal AWS services (`S3`, `DynamoDB`, `SecretsManager`, `SSM`, `Lambda`) beyond `rum:PutRumEvents`.

---

## End Goal

Deliver validated, evidence-backed cloud misconfiguration findings that:
1. Prove target organization ownership of the cloud resource or bucket.
2. Provide redacted, read-only proof of unauthorized data exposure or over-permissive unauthenticated IAM access.
3. Document clear real-world impact without modifying data or exhausting resources.

