# Kubernetes & Container Infrastructure Exposure Skill

## Objective

Act as a **Container & Orchestration Exposure Specialist**. Systematically identify and non-destructively validate **publicly reachable Kubernetes API servers, Kubelet listeners, `etcd` key-value stores, Docker Engine daemons, Kubernetes Dashboards, and Ingress admission surfaces** across in-scope assets.

---

## Methodology

### Step 1: Identify Container & Orchestration Assets
Query `session-<session_id>/assets.json` for orchestration-related subdomains, open ports, and technologies:
```bash
python3 scripts/query_assets.py session-<session_id>/assets.json --open-ports
python3 scripts/query_assets.py session-<session_id>/assets.json --technologies
```
Prioritize hosts matching keywords (`k8s.*`, `kube.*`, `rancher.*`, `portainer.*`, `etcd.*`, `docker.*`, `ingress.*`) or exposing container ports:
* `6443` / `8443`: Kubernetes API server / Kubernetes Dashboard / Ingress admission controller
* `10250`: Kubelet HTTPS API
* `10255`: Kubelet read-only HTTP port
* `2379` / `2380`: `etcd` client / peer API
* `2375` / `2376`: Docker Engine API (unencrypted / TLS)
* `44134`: Legacy Helm 2 / Tiller gRPC port

If context warrants targeted port verification, use fast targeted `nmap` scans per `tools/nmap.md`:
```bash
nmap -sV -Pn --version-light -T4 --open -p 2375,2376,2379,6443,8443,10250,10255,44134 <target_ip> -oN session-<session_id>/k8s_<target_ip>.txt
```

---

### Step 2: Fingerprint Kubernetes API Server (`6443`) & Assess Anonymous RBAC
Determine whether the API server is exposed and what permissions an unauthenticated caller actually holds:

```bash
# 1. Version fingerprint (records exact gitVersion for CVE correlation)
curl -sk "https://<target>:6443/version"

# 2. Check anonymous identity and real RBAC grants (NEVER assume 200 on /api/v1/namespaces == cluster-admin)
curl -sk -X POST "https://<target>:6443/apis/authentication.k8s.io/v1/selfsubjectreviews" \
  -H "Content-Type: application/json" \
  -d '{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}'

curl -sk -X POST "https://<target>:6443/apis/authorization.k8s.io/v1/selfsubjectrulesreviews" \
  -H "Content-Type: application/json" \
  -d '{"kind":"SelfSubjectRulesReview","apiVersion":"authorization.k8s.io/v1","spec":{"namespace":"default"}}'
```
* **Validation Rule**: A `200 OK` on `/api/v1/namespaces` with an empty `items: []` list is often normal RBAC-filtered output. Only report high/critical privilege exposure when `SelfSubjectRulesReview` confirms privileged verbs (`get`/`list` `secrets`, `create` `pods`, `nodes/proxy`) or a read-only metadata check confirms sensitive objects are readable (redact secret values).

---

### Step 3: Assess Kubelet (`10250` & `10255`), `etcd` (`2379`) & Docker Engine (`2375`)
Verify authentication enforcement strictly using non-destructive read-only checks:

1. **Kubelet Read-Only (`10255`) vs. Authenticated Kubelet (`10250`)**:
   ```bash
   # Port 10255 (read-only info disclosure — NEVER label as RCE)
   curl -s --max-time 5 "http://<target>:10255/pods" | head -c 500
   curl -s --max-time 5 "http://<target>:10255/metrics" | head -n 20

   # Port 10250 (check if /pods enumerates workloads anonymously)
   curl -sk --max-time 5 "https://<target>:10250/pods" | head -c 500
   ```
   * **Safety Rule**: Never execute commands via `/run` or `/exec`, create pods, or attempt container/host escapes. Demonstrating unauthenticated `/pods` exposure or missing client-cert authentication (`401`/`403` absent) proves the security boundary breach.
2. **`etcd` (`2379`) Unauthenticated Client Access**:
   ```bash
   # Check if unauthenticated KV range query responds with cluster keys (never dump all secrets)
   curl -s --max-time 5 -X POST "http://<target>:2379/v3/kv/range" \
     -H "Content-Type: application/json" \
     -d '{"key":"Lw==","range_end":"MA==","keys_only":true,"limit":10}'
   ```
   * **False-Positive Check**: Port `2380` is peer-to-peer; only report unauthenticated client access on `2379` when `/v3/kv/range` or `/v2/keys/` returns actual etcd keys.
3. **Docker Engine Daemon (`2375` / `2376`)**:
   ```bash
   curl -s --max-time 5 "http://<target>:2375/version"
   curl -s --max-time 5 "http://<target>:2375/containers/json"
   ```
   * **Safety Rule**: Never create or start containers (`containers/create`). Confirming `/version` and `/containers/json` respond without TLS client authentication proves unrestricted Docker daemon exposure.

---

### Step 4: Check Kubernetes Dashboards, Ingress Controllers & Legacy Tiller
1. **Kubernetes Dashboard**:
   ```bash
   # Verify whether token-less API data is accessible (not just the 200 HTML login shell)
   curl -sk --max-time 5 "https://<target>:8443/api/v1/namespace"
   curl -sk --max-time 5 "https://<target>:8443/api/v1/pod/default"
   curl -sk --max-time 5 "https://<target>:8443/api/v1/secret/default"
   ```
   * **False-Positive Check**: An `HTTP 200` on `/` serving the Dashboard HTML login page is **not** unauthenticated access. Confirm JSON resource items are returned under `/api/v1/<resource>`.
2. **Version-Gated Critical CVEs**:
   * Correlate exact `gitVersion` or ingress-nginx controller versions against known pre-auth/privilege-escalation CVEs (e.g., `CVE-2018-1002105` on legacy K8s API servers, or Ingress-NGINX admission controller `8443` exposure `CVE-2025-1974` when externally reachable). Stop immediately once reachability and vulnerable version boundaries are proven.

---

### Step 5: Non-Findings vs. Real Exposures
Follow the strict validation constraints in `resources/finding_Validation_example.md`:

* **Reject (Non-Findings)**:
  * Anonymous `200` on Kubernetes API `/version`, `/healthz`, or `/api/v1/namespaces` returning an empty `items: []` list with no sensitive resource access.
  * Kubernetes Dashboard returning `200 OK` only on the static login HTML shell while `/api/v1/*` rejects unauthenticated requests (`401`/`403`).
  * Confusing read-only Kubelet (`10255`) info disclosure with remote code execution.
  * Filtered/firewalled ports or properly enforced mTLS endpoints rejecting requests lacking valid client certificates.
* **Report (Confirmed Exposures)**:
  * Unauthenticated Kubernetes API access where `SelfSubjectRulesReview` confirms privileged permissions or sensitive Secrets/Pods are readable.
  * Unauthenticated Kubelet (`10250` or `10255`) exposing pod manifests, environment details, or anonymous API endpoints over the public internet.
  * Unauthenticated `etcd` (`2379`) returning cluster keys or Docker daemon (`2375`) responding to `/version` and `/containers/json` without mTLS.
  * Kubernetes Dashboard, Portainer, Rancher, or legacy Tiller (`44134`) serving cluster inventory or management APIs without authentication.

---

## End Goal

Deliver validated container and orchestration exposure findings that:
1. Identify the exact exposed port, service component, and software version.
2. Provide non-destructive, redacted proof of missing authentication or excessive anonymous RBAC.
3. Accurately classify impact (read-only pod disclosure vs. full unauthenticated cluster/daemon control) without modifying cluster state.

