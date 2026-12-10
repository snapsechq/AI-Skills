# GCP Deep Security Specialization Playbook

Use this playbook alongside the 7 `skills/*.md` guides whenever `cloud_platform` is `gcp`.

## 1. Project, Organization Policy & Asset Enumeration
```bash
gcloud projects list
gcloud config get-value project
gcloud services list --enabled --project <project-id>
# Check key Organization Policies (compensating controls)
gcloud resource-manager org-policies describe constraints/storage.publicAccessPrevention --project=<project-id>
gcloud resource-manager org-policies describe constraints/iam.disableServiceAccountKeyCreation --project=<project-id>
```

## 2. CloudSploit / CSPM Blind Spots to Proactively Hunt
1. **IAM & Service Account Impersonation Chains:**
   - `allUsers` or `allAuthenticatedUsers` in `projects get-iam-policy` or resource-level IAM policies.
   - `roles/iam.serviceAccountTokenCreator`, `roles/iam.serviceAccountUser`, or `iam.serviceAccounts.actAs` granted to broad principals or default Compute Engine service accounts (`<project-number>-compute@developer.gserviceaccount.com` with `roles/editor`).
   - User-managed Service Account Keys (`gcloud iam service-accounts keys list --managed-by=user`).
   - Custom roles with `iam.roles.update` or `deploymentmanager.deployments.create`.
2. **Serverless & Modern Compute:**
   - **Cloud Functions / Cloud Run** allowing unauthenticated invocation (`roles/cloudfunctions.invoker` or `roles/run.invoker` bound to `allUsers`) AND inspect env vars for secrets (`gcloud functions describe`, `gcloud run services describe`).
   - **Compute Engine Metadata** without `enable-oslogin` or with legacy metadata endpoints (`disable-legacy-endpoints` not `true`) and broad OAuth scopes (`cloud-platform`).
   - **GKE Clusters** with public control plane (`masterAuthorizedNetworksConfig` disabled), legacy ABAC enabled, or Workload Identity disabled.
3. **Storage, BigQuery & Artifact Registry:**
   - **Cloud Storage** buckets without Uniform Bucket-Level Access (`uniformBucketLevelAccess.enabled: false`) or with `allUsers`/`allAuthenticatedUsers`.
   - **BigQuery Datasets** shared with `allUsers`, `allAuthenticatedUsers`, or external domains (`bq show --format=prettyjson`).
   - **Artifact Registry / GCR** repositories with public IAM bindings.
4. **Network & Database:**
   - **VPC Firewall Rules** with `sourceRanges: ["0.0.0.0/0"]` (verify target tags actually match live VM instances before confirming).
   - **Cloud SQL** instances with `ipv4Enabled: true` and `authorizedNetworks` containing `0.0.0.0/0`, or `requireSsl: false`.
