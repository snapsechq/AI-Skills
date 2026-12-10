# Hunt: RCE & Insecure Deserialization (Infrastructure & Middleware)

Adapted from `hunt-rce` and `hunt-deserialization`. Target network-exposed middleware, app servers, RPC endpoints, and caches.

## 1. Confirmation Boundary
- Prove RCE safely with read-only, non-destructive commands (`id`, `whoami`, `hostname`) or OOB DNS/HTTP callback (`nslookup <token>.<oob>`). Never write webshells to production disks, drop tables, or crash daemons.

## 2. Middleware & Service RCE Vectors
- **Jenkins (`/script`, `/asynchPeople`):** Unauthenticated Script Console (`println "id".execute().text`) or CVE-2024-23897 CLI arbitrary file read.
- **Apache Tomcat (`/manager/html`, `/host-manager/html`, AJP `8009`):** Default/weak creds (`tomcat:s3cret`, `admin:admin`), or Ghostcat (`CVE-2020-1938`) AJP file read/inclusion.
- **Spring Boot Actuator (`/actuator/env`, `/actuator/jolokia`, `/actuator/heapdump`):** Heapdump credential extraction, Jolokia MBean RCE, or `/env` + `/refresh` SSTI/RCE.
- **Redis (`6379`) / Memcached (`11211`):** Unauthenticated `INFO` / `CONFIG GET dir` (do not overwrite `authorized_keys` or cron on prod—prove unauth `CONFIG` write/read boundary).
- **Apache Struts / PHP-FPM (`9000`) / FastCGI:** Exposed FastCGI port `9000` allows direct PHP RCE; Struts OGNL probes (`%{7*7}`).

## 3. Insecure Deserialization
- **Java (`1099` RMI, `9010` JMX, WebLogic `7001` T3/IIOP, JBoss `8080/9990`, HTTP `rO0AB` / `AC ED 00 05`):**
  - Fingerprint Java serialized magic bytes (`AC ED 00 05` raw, `rO0AB` base64, `H4sI` gzipped) in HTTP params, cookies, ViewState, or RMI/T3 listeners.
  - Verify via safe `URLDNS` OOB gadget (`ysoserial URLDNS http://<token>.<oob>`) rather than destructive `CommonsCollections` exec payloads.
- **Python (`pickle` / `gASV` base64), PHP (`O:4:"..."`), .NET (`__VIEWSTATE` without MAC):** Identify unauthenticated/unsigned serialized blobs and prove deserialization via safe OOB DNS or harmless type-error differential.
