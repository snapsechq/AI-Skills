# Oracle Cloud Infrastructure (OCI) Deep Security Specialization Playbook

Use this playbook alongside the 7 `skills/*.md` guides whenever `cloud_platform` is `oracle`.

## 1. Tenancy & Recursive Compartment Enumeration
In OCI, resources live inside **compartments**—never audit only the root compartment:
```bash
oci iam compartment list --compartment-id <tenancy-ocid> --compartment-id-in-subtree true --all
oci iam region-subscription list
```

## 2. CloudSploit / CSPM Blind Spots to Proactively Hunt
1. **OCI IAM Policy Grammar & Privilege Escalation:**
   - Broad tenancy policies: `Allow group <g> to manage all-resources in tenancy` or `Allow any-user to ...`.
   - Dynamic Groups with overly broad matching rules (`ANY {instance.compartment.id = '...'}`) granted `manage` permissions.
   - Policies granting `manage policies` or `manage groups` in tenancy (direct admin escalation).
   - User API keys, Auth Tokens, and Customer Secret Keys older than 90 days (`oci iam user api-key list`).
2. **Object Storage & Pre-Authenticated Requests (PARs):**
   - Buckets with `public-access-type` set to `ObjectRead` or `ObjectReadWithoutList` (`oci os bucket list --compartment-id <cid>`).
   - Active **Pre-Authenticated Requests (PARs)** with `access-type: AnyObjectReadWrite` or long expiration (`oci os preauth-request list`).
   - Buckets encrypted with Oracle-managed keys instead of OCI Vault CMK where required.
3. **VCN Network Security (Security Lists vs NSGs):**
   - Both **Security Lists** (`oci network security-list list`) AND **Network Security Groups** (`oci network nsg list` + `nsg rules list`) must be checked for `0.0.0.0/0` ingress on `22`, `3389`, `1521` (Oracle DB), `3306`, `5432`.
   - Public IPs attached to Compute instances (`oci compute instance list-vnics`) and Bastion service gaps.
4. **Databases, OKE & Vault:**
   - **Autonomous Database / DB Systems** with public endpoints (`is-access-control-enabled: false` or `whitelisted-ips` containing `0.0.0.0/0`).
   - **OKE (Kubernetes)** clusters with public Kubernetes API endpoints (`is-public-ip-enabled: true`) and unencrypted secrets.
   - **OCI Vault** keys without rotation or overly broad `use key-family` policies.
