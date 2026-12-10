# Microsoft Azure Deep Security Specialization Playbook

Use this playbook alongside the 7 `skills/*.md` guides whenever `cloud_platform` is `azure`.

## 1. Subscription & Tenant Baseline Enumeration
```bash
az account list --output table
az account show
az group list --output table
```

## 2. CloudSploit / CSPM Blind Spots to Proactively Hunt
1. **Entra ID, RBAC & Managed Identity Escalation:**
   - Excessive `Owner`, `Contributor`, or `User Access Administrator` assignments at Subscription or Management Group scope (`az role assignment list --all`).
   - **Managed Identities** (System/User-assigned) attached to VMs, App Services, or Automation Accounts with high subscription RBAC roles.
   - **Custom RBAC Roles** with `Microsoft.Authorization/*/write` or `*/action` wildcards.
   - **App Registrations / Service Principals** with long-lived or non-expiring client secrets, or overly permissive Microsoft Graph API permissions (`Application.ReadWrite.All`, `Directory.ReadWrite.All`).
2. **Storage Accounts & SAS Tokens:**
   - `allowBlobPublicAccess: true` combined with container `publicAccess` (`Blob` or `Container`).
   - `supportsHttpsTrafficOnly: false` or `minimumTlsVersion` < `TLS1_2`.
   - `allowSharedKeyAccess: true` without network ACLs (`defaultAction: Allow`).
3. **Key Vault & Secrets:**
   - **Azure Key Vault** using legacy Access Policies with broad `get,list` secret/key/certificate permissions, missing `enableSoftDelete` / `enablePurgeProtection`, or `publicNetworkAccess: Enabled` with no firewall rules.
   - **App Service / Function App** Application Settings (`az webapp config appsettings list`) storing plaintext connection strings or API keys, or SCM/Kudu endpoints exposed publicly without IP restrictions.
4. **Network, Compute & AKS:**
   - **NSGs** allowing `*` or `0.0.0.0/0` on `22`, `3389`, `1433`, `3306`, `5432` — correlate with attached NICs/Subnets and Public IPs (`az network nsg list`).
   - **AKS Clusters** with public API server (`authorizedIpRanges` unset), local accounts enabled, or Azure Policy add-on disabled.
   - **Azure SQL / Cosmos DB** with `0.0.0.0` ("Allow Azure services") or `0.0.0.0 - 255.255.255.255` firewall rules.
