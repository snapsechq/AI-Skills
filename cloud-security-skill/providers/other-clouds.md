# Additional Cloud Providers Specialization Playbook

Use this playbook alongside the 7 `skills/*.md` guides whenever `cloud_platform` is `digitalocean`, `alibaba`, `cloudflare`, `ibm`, or another non-big-4 cloud provider.

---

## 1. DigitalOcean (`digitalocean`)
- **CLI / Auth:** `doctl account get` (uses `DIGITALOCEAN_ACCESS_TOKEN`).
- **Key Audit Checks:**
  - **Cloud Firewalls (`doctl compute firewall list`):** Droplets with public IPs not bound to any Cloud Firewall, or rules allowing `0.0.0.0/0` on `22`, `3389`, `2375`, `5432`, `3306`, `6379`.
  - **Spaces (Object Storage):** Publicly listable Spaces (`s3cmd` / anonymous HTTP GET to `https://<space>.<region>.digitaloceanspaces.com/`) and permissive CORS policies.
  - **Managed Databases (`doctl databases list`):** Missing `trusted_sources` (open to all internet IPs).
  - **Kubernetes (DOKS):** Publicly exposed control plane or unauthenticated dashboard/metrics.
  - **App Platform / Functions:** Plaintext secrets in app spec/env vars (`doctl apps list`).

## 2. Alibaba Cloud / Aliyun (`alibaba`)
- **CLI / Auth:** `aliyun sts GetCallerIdentity` (uses `ALIBABA_CLOUD_ACCESS_KEY_ID`, `ALIBABA_CLOUD_ACCESS_KEY_SECRET`, `ALIBABA_CLOUD_REGION_ID`).
- **Key Audit Checks:**
  - **RAM (IAM):** Root AccessKeys active; RAM users with `AdministratorAccess` or console login without MFA (`aliyun ram ListUsers`, `ListPoliciesForUser`).
  - **OSS (Object Storage):** Buckets with `public-read` or `public-read-write` ACL (`aliyun oss ls`, `GetBucketAcl`).
  - **Security Groups:** `0.0.0.0/0` ingress on management/DB ports (`aliyun ecs DescribeSecurityGroupAttribute`).
  - **RDS:** IP whitelists containing `0.0.0.0/0` (`aliyun rds DescribeDBInstanceIPArrayList`).

## 3. Cloudflare (`cloudflare`)
- **API / Auth:** `GET https://api.cloudflare.com/client/v4/user/tokens/verify` (uses `CLOUDFLARE_API_TOKEN`).
- **Key Audit Checks:**
  - **API Token Over-Privilege:** Tokens scoped to `All zones` with `Edit` permissions instead of least-privilege per-zone tokens.
  - **SSL/TLS Mode:** Zones set to `off` or `flexible` (plaintext origin traffic) instead of `full (strict)`.
  - **R2 Buckets:** Publicly exposed `r2.dev` subdomains or custom domains exposing sensitive objects.
  - **Workers / Pages:** Secrets exposed in public bindings, unauthenticated Worker routes, or overly permissive CORS.
  - **Zero Trust / Access:** Missing Access policies on internal/admin subdomains, or bypasses allowing direct origin IP access.

## 4. IBM Cloud (`ibm`)
- **CLI / Auth:** `ibmcloud target` (uses `IBMCLOUD_API_KEY`).
- **Key Audit Checks:**
  - **IAM:** Users/Service IDs with `Administrator` role at account level (`ibmcloud iam user-policies`, `service-policies`).
  - **Cloud Object Storage (COS):** Buckets with `Public Access` enabled or anonymous IAM access.
  - **VPC Security Groups:** Rules allowing `0.0.0.0/0` on `22`, `3389`, DB ports (`ibmcloud is security-groups`).
  - **Key Protect / Secrets Manager:** Missing key rotation or public-only endpoints.
