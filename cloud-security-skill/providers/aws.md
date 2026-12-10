# AWS Deep Security Specialization Playbook

Use this playbook alongside the 7 `skills/*.md` guides whenever `cloud_platform` is `aws`.

## 1. Multi-Region & Account Baseline Enumeration
Never audit only `us-east-1` or the default region. Enumerate all enabled regions:
```bash
aws ec2 describe-regions --query "Regions[*].RegionName" --output text
aws sts get-caller-identity
aws s3control get-public-access-block --account-id <account-id>
```

## 2. CloudSploit / CSPM Blind Spots to Proactively Hunt
CloudSploit checks individual rules in isolation and routinely misses **chained** or **runtime** exposures:
1. **IAM Privilege Escalation Paths (20+ Vectors):**
   - `iam:CreatePolicyVersion`, `iam:SetDefaultPolicyVersion`
   - `iam:PassRole` + `lambda:CreateFunction` / `ec2:RunInstances` / `glue:CreateDevEndpoint` / `cloudformation:CreateStack`
   - `iam:AttachUserPolicy` / `AttachRolePolicy` / `AttachGroupPolicy` / `PutUserPolicy` / `PutRolePolicy`
   - `iam:UpdateAssumeRolePolicy` + `sts:AssumeRole`
   - **Cross-Account Trust Without `ExternalId` / Wildcard `Principal: "*"`** in Role Trust Policies (`aws iam list-roles`).
2. **Compute & Serverless Exposure:**
   - **EC2 IMDSv1 (`HttpTokens: optional`)** combined with over-privileged Instance Profiles.
   - **EBS Snapshots & AMIs** shared publicly (`aws ec2 describe-snapshots --owner-ids self --restorable-by-user-ids all`).
   - **Lambda Function URLs** (`AuthType: NONE`) & **Environment Variables** containing plaintext API keys/DB passwords (`aws lambda list-functions`).
   - **API Gateway** routes with `authorizationType: NONE` and no WAF/resource policy.
3. **Containers & Registries:**
   - **ECR Repositories** with public or wildcard repository policies (`aws ecr describe-repositories`, `get-repository-policy`).
   - **EKS Clusters** with `endpointPublicAccess: true` and `publicAccessCidrs: ["0.0.0.0/0"]` (`aws eks describe-cluster`).
4. **Data, KMS & Secrets:**
   - **RDS / Redshift Snapshots** shared publicly (`describe-db-snapshots --snapshot-type public`).
   - **KMS Key Policies** allowing `Principal: "*"` without `Condition`.
   - **Secrets Manager / SSM Parameter Store** resource policies or unencrypted `String` parameters holding secrets.
   - **SQS / SNS** resource policies allowing `Principal: "*"` without `aws:SourceArn`.

## 3. Verification & Compensating Controls
- **S3 Public Access:** Check BOTH bucket-level AND account-level `s3control get-public-access-block`. Only reject if all 4 flags (`BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets`) are `true` at either level (or bucket policy/ACL is genuinely private).
- **Security Groups:** Check `describe-network-interfaces --filters Name=group-id,Values=<sg-id>` AND whether attached instances have public IPs / IGW routes.
