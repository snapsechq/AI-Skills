# Hunt: Reverse Proxies, HTTP Smuggling, gRPC & WebSockets

Adapted from `hunt-http-smuggling`, `hunt-host-header`, `hunt-grpc`, and `hunt-websocket`.

## 1. Host Header & Reverse-Proxy Routing Bypass
- Test `Host: 127.0.0.1`, `Host: localhost`, `Host: internal.corp`, and `X-Forwarded-Host` / `X-Original-URL` / `X-Rewrite-URL` on exposed HTTP ports (`80, 443, 8080, 8443`) to reach internal virtual hosts or bypass path ACLs (`/admin`, `/actuator`).
- Compare response status, length, and title against baseline; chase any routing delta.

## 2. HTTP Request Smuggling (CL.TE / TE.CL / H2.CL)
- Detect front-end/back-end desynchronization on reverse proxies (HAProxy, Nginx, Envoy, ALB, CloudFront) using safe timing probes (non-destructive `CL.TE` / `TE.CL` differential timeouts) without poisoning other users' traffic.

## 3. gRPC Endpoints (Ports `50051`, `9090`, `443`, `8443`)
- Probe for **gRPC Server Reflection** (enumerates all services, methods, and protobuf schemas without auth):
  ```bash
  grpcurl -plaintext <TARGET>:50051 list
  grpcurl -insecure <TARGET>:443 list
  ```
- If reflection is enabled, describe every service (`grpcurl ... describe <service>`) and test unauthenticated unary calls.

## 4. WebSockets (`ws://`, `wss://`)
- Inspect WebSocket handshakes for:
  - Missing `Origin` header validation (Cross-Site WebSocket Hijacking — CSWSH).
  - Unauthenticated connection acceptance (`wscat -c wss://<TARGET>/ws`) leaking real-time telemetry, logs, or admin events.
  - Injection (SQLi/XSS/Command) inside WebSocket JSON frames.
