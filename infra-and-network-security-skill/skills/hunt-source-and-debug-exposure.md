# Hunt: Source Leaks, Debug Endpoints & Exposed Configs

Adapted from `hunt-source-leak`, `hunt-api-misconfig`, and `hunt-misc`. Run against **every** HTTP/HTTPS port (`80, 443, 3000, 5000, 8000, 8080, 8443, 8888, 9000, 9090`) discovered during recon.

## 1. Mandatory Top-Path & Artifact Sweep
Probe every HTTP listener for:
- **VCS & Environment Leaks:** `/.git/HEAD` (check for `ref: refs/heads/`), `/.git/config`, `/.svn/entries`, `/.env`, `/.env.bak`, `/config.json`, `/application.yml`, `/appsettings.json`, `/.DS_Store`.
- **Debug, Metrics & Status Endpoints:**
  - `/actuator`, `/actuator/env`, `/actuator/heapdump`, `/actuator/mappings`, `/actuator/beans`
  - `/metrics` (Prometheus), `/debug/pprof/`, `/debug/vars` (Go expvar), `/server-status` (Apache), `/nginx_status`
  - `/phpinfo.php`, `/info.php`, `/elmah.axd`, `/trace.axd`
- **API Specs & Hidden Routes:**
  - `/swagger-ui.html`, `/swagger/v1/swagger.json`, `/openapi.json`, `/v2/api-docs`, `/v3/api-docs`, `/graphql`, `/graphiql`
  - `robots.txt` and `sitemap.xml` — **read every `Disallow` line and probe it**.

## 2. Soft-404 & Secret Harvesting
- Never ignore a `404` or `200` with a large body—diff body size against a random non-existent path (`/nonexistent_probe_999`).
- Fetch exposed JS bundles and source maps (`*.js.map`) and grep for cloud keys (`AKIA...`, `AIza...`), JWTs, database URIs, and internal hostnames.
- If Swagger/OpenAPI is exposed, test **every** documented endpoint for unauthenticated access and BOLA/IDOR.
