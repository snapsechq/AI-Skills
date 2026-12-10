# Hunt: GraphQL, gRPC, WebSockets & API Misconfigs

Adapted from `hunt-graphql`, `hunt-fintech-graphql`, `hunt-grpc`, `hunt-websocket`, and `hunt-api-misconfig`.

## 1. GraphQL (`hunt-graphql`, `hunt-fintech-graphql`)
- **Introspection & Schema Discovery:** Probe `/graphql`, `/api/graphql`, `/v1/graphql` with `{ __schema { types { name fields { name } } } }`. If disabled, test field-suggestion leaks (`{ __typ }`) or GraphiQL/Playground UIs.
- **Authorization & BOLA/BFLA:** Test queries and **mutations** (`updateUser`, `deleteItem`, `transferFunds`) without auth or with another user's ID.
- **Batching & Aliasing:** Send batched array queries `[{...}, {...}]` or aliased queries (`a1: login(...) a2: login(...)`) to bypass rate limits/OTP limits.
- **Nested Query Depth / DoS:** Check if deeply nested circular queries (`user { friends { friends { ... } } }`) are uncapped (safe depth=5 check).

## 2. gRPC (`hunt-grpc`)
- Probe gRPC ports/endpoints for Server Reflection (`grpcurl -insecure <HOST>:<PORT> list`) and test unauthenticated unary calls.

## 3. WebSockets (`hunt-websocket`)
- In `obscura serve` + CDP, inspect `ws://`/`wss://` handshakes:
  - Test **CSWSH** (connecting with `Origin: https://evil.com` + victim cookies).
  - Test unauthenticated WebSocket connections and injection (`XSS`/`SQLi`/`IDOR`) inside WebSocket JSON frames.
