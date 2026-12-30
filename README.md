# abridge relay (Node.js / Render)

Node.js port of the Deno relay in `../relay-deno/main.ts` (itself a port of
the Cloudflare Worker relay in `../android-agent-bridge/relay/`).
Protocol-compatible with the Android app and the box CLI. Car chat routes
are omitted, same as the Deno version. Only dependency: `ws`.

## Routes

- `GET /health` → `{"ok":true}`
- `POST /v1/pair/start` (Bearer `RELAY_ADMIN_TOKEN`) → `{room, pairCode, agentToken}`
- `POST /v1/pair/claim` `{room, pairCode, deviceName?}` → `{deviceToken}`
- `POST /v1/revoke` `{room}` + Bearer device/agent token → `{ok:true}`
- `WS /v1/room/<room>/device` (Bearer device token)
- `WS /v1/room/<room>/agent` (Bearer agent token)

Tokens/pair codes are stored only as SHA-256 hashes. Pair codes are
single-use, 10-minute expiry. If `RELAY_ADMIN_TOKEN` is unset,
`/v1/pair/start` fails closed.

## Storage: in-memory only — re-pair after restart

Render free Web Service instances have no persistent disk, so token hashes
and pair records live in memory (`Map`). Any restart, redeploy, or
free-tier spin-down (after ~15 min idle) wipes all rooms: the phone and the
box must pair again (new `pair/start` + tap Pair on the phone). The
`RELAY_ADMIN_TOKEN` itself is an env var and survives restarts.

Free-tier spin-down also means the first request after idle can take
~30–60s while the instance wakes; `/health` is a good wake-up ping before
pairing or connecting.

## Deploy (Render)

1. Push this directory to a Git repo (or use a Render Blueprint / manual
   Web Service pointing at it).
2. Create a **Web Service** (free instance type):
   - Runtime: Node
   - Build command: `npm install`
   - Start command: `npm start` (runs `node server.js`)
3. Environment variables:
   - `RELAY_ADMIN_TOKEN` — required, a long random secret
     (e.g. `openssl rand -hex 32`). Set it in the Render dashboard;
     never commit it.
   - `PORT` — injected by Render automatically; do not set it manually.
     The server listens on `process.env.PORT` (fallback 10000 locally).
4. Verify: `curl https://<service>.onrender.com/health` → `{"ok":true}`
   (allow up to a minute on the first hit while the free instance wakes).
5. Pair from the box:
   `npx tsx src/cli.ts pair --relay https://<service>.onrender.com --admin-token <token>`

## Local run

```sh
npm install
RELAY_ADMIN_TOKEN=<secret> PORT=10000 npm start
```

Note: the relay can see frame text (screen element trees). There is no
end-to-end encryption, same as the Cloudflare/Deno versions. Keep
screenshots off and blacklist sensitive apps on the phone.
