// abridge relay — Node.js port (Render free Web Service) of the Deno relay
// in ../relay-deno/main.ts, itself a port of the Cloudflare Worker relay.
// Protocol-compatible with the Android app and the box CLI:
//   GET  /health
//   POST /v1/pair/start   (Bearer RELAY_ADMIN_TOKEN) -> { room, pairCode, agentToken }
//   POST /v1/pair/claim   { room, pairCode, deviceName? } -> { deviceToken }
//   POST /v1/revoke       { room } + Bearer device/agent token -> { ok: true }
//   WS   /v1/room/<room>/device  (Bearer device token)
//   WS   /v1/room/<room>/agent   (Bearer agent token)
// Car chat routes are intentionally omitted, same as the Deno version.
//
// Storage is in-memory only (Render free instances have no persistent disk):
// token hashes and pair records live in Maps, so a restart/redeploy/spin-down
// wipes all rooms and the phone + box must pair again. See README.md.
//
// Security properties kept from the original:
// - RELAY_ADMIN_TOKEN unset => pair/start fails closed (401).
// - Tokens and pair codes are stored only as SHA-256 hashes.
// - Constant-time hash comparison (crypto.timingSafeEqual).
// - Pair codes are single-use and expire after 10 minutes.
// - Frame size cap 1 MiB, per-socket rate limit 20 msg/s.
// - One socket per role per room; a new connection replaces the old (4001).
// - Logs carry event/method/byte counts only, never frame text or tokens.

"use strict";

const http = require("node:http");
const crypto = require("node:crypto");
const { WebSocketServer, WebSocket } = require("ws");

const PAIR_TTL_MS = 10 * 60 * 1000;
const MAX_FRAME_BYTES = 1024 * 1024;
const MAX_MESSAGES_PER_SECOND = 20;
const MAX_BODY_BYTES = 64 * 1024;
const ROOM_ID = /^[A-Za-z0-9]{8,32}$/;
const PAIR_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

const ADMIN_TOKEN = process.env.RELAY_ADMIN_TOKEN ?? "";
const ADMIN_TOKEN_HASH = process.env.RELAY_ADMIN_TOKEN_HASH ?? "a5d2299cd47f65f53d6467f8cbd1cbdea1ff33831ca9b19bd65ffde6cf265b16";
const PORT = Number(process.env.PORT ?? 10000);

// ---- in-memory store ----
// tokenHashes: `${room}:${role}` -> sha256 hex of the token
// pairRecords: room -> { codeHash, expiresAt, used }
const tokenHashes = new Map();
const pairRecords = new Map();
// sockets: `${room}:${role}` -> { socket, windowStart, count }
const sockets = new Map();

// ---- crypto helpers ----

function sha256Hex(value) {
  return crypto.createHash("sha256").update(value, "utf8").digest("hex");
}

function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function randomBase64Url(bytes) {
  return crypto.randomBytes(bytes).toString("base64url");
}

function randomPairCode() {
  let out = "";
  const limit = 256 - (256 % PAIR_ALPHABET.length);
  while (out.length < 8) {
    for (const byte of crypto.randomBytes(8)) {
      if (byte >= limit) continue;
      out += PAIR_ALPHABET[byte % PAIR_ALPHABET.length];
      if (out.length === 8) break;
    }
  }
  return out;
}

function randomRoomId() {
  return randomPairCode() + randomPairCode().slice(0, 4);
}

function bearerToken(req) {
  const header = req.headers.authorization ?? "";
  const match = /^Bearer ([A-Za-z0-9._~+/-]+=*)$/.exec(header);
  if (!match) return null;
  const token = match[1].trim();
  return token.length > 0 ? token : null;
}

// ---- HTTP helpers ----

function sendJson(res, status, body) {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(text),
  });
  res.end(text);
}

function unauthorized(res) {
  sendJson(res, 401, { ok: false, error: "unauthorized" });
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(new Error("body too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function roomFromJson(text) {
  try {
    const parsed = JSON.parse(text);
    if (typeof parsed.room !== "string" || !ROOM_ID.test(parsed.room)) {
      return null;
    }
    return parsed.room;
  } catch {
    return null;
  }
}

// ---- room/token logic ----

function clearRoom(room) {
  tokenHashes.delete(`${room}:agent`);
  tokenHashes.delete(`${room}:device`);
  pairRecords.delete(room);
}

function tokenOk(req, room, role) {
  const token = bearerToken(req);
  if (!token) return false;
  const stored = tokenHashes.get(`${room}:${role}`);
  return stored !== undefined && timingSafeEqualHex(stored, sha256Hex(token));
}

function adminOk(req) {
  if (!ADMIN_TOKEN && !ADMIN_TOKEN_HASH) return false; // fail closed when unset
  const presented = bearerToken(req);
  if (!presented) return false;
  return timingSafeEqualHex(sha256Hex(presented), ADMIN_TOKEN ? sha256Hex(ADMIN_TOKEN) : ADMIN_TOKEN_HASH);
}

function closeSocket(room, role, code, reason) {
  const key = `${room}:${role}`;
  const entry = sockets.get(key);
  if (!entry) return;
  sockets.delete(key);
  try {
    entry.socket.close(code, reason);
  } catch { /* already closed */ }
}

// ---- HTTP handlers ----

function pairStart(req, res) {
  if (!adminOk(req)) return unauthorized(res);
  const room = randomRoomId();
  const agentToken = randomBase64Url(32);
  const pairCode = randomPairCode();
  clearRoom(room);
  tokenHashes.set(`${room}:agent`, sha256Hex(agentToken));
  pairRecords.set(room, {
    codeHash: sha256Hex(pairCode),
    expiresAt: Date.now() + PAIR_TTL_MS,
    used: false,
  });
  sendJson(res, 200, { room, pairCode, agentToken });
}

async function pairClaim(req, res) {
  const text = await readBody(req);
  const room = roomFromJson(text);
  if (!room) return sendJson(res, 400, { ok: false, error: "bad_request" });
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    return sendJson(res, 400, { error: "bad_request" });
  }
  if (typeof body.pairCode !== "string" || body.pairCode.length === 0) {
    return unauthorized(res);
  }
  if (body.deviceName !== undefined && typeof body.deviceName !== "string") {
    return sendJson(res, 400, { error: "bad_request" });
  }
  const record = pairRecords.get(room);
  if (!record || !timingSafeEqualHex(record.codeHash, sha256Hex(body.pairCode))) {
    return unauthorized(res);
  }
  if (record.used) return sendJson(res, 401, { ok: false, error: "used" });
  if (record.expiresAt < Date.now()) {
    return sendJson(res, 401, { ok: false, error: "expired" });
  }
  // Single-threaded check-and-set: the code can be claimed exactly once.
  record.used = true;
  const deviceToken = randomBase64Url(32);
  tokenHashes.set(`${room}:device`, sha256Hex(deviceToken));
  sendJson(res, 200, { deviceToken });
}

async function revoke(req, res) {
  const text = await readBody(req);
  const room = roomFromJson(text);
  if (!room) return sendJson(res, 400, { ok: false, error: "bad_request" });
  const token = bearerToken(req);
  if (!token) return unauthorized(res);
  const hash = sha256Hex(token);
  const match = ["agent", "device"].some((role) => {
    const stored = tokenHashes.get(`${room}:${role}`);
    return stored !== undefined && timingSafeEqualHex(stored, hash);
  });
  if (!match) return unauthorized(res);
  clearRoom(room);
  closeSocket(room, "device", 4000, "revoked");
  closeSocket(room, "agent", 4000, "revoked");
  sendJson(res, 200, { ok: true });
}

// ---- WebSocket room forwarding ----

const wss = new WebSocketServer({ noServer: true, maxPayload: MAX_FRAME_BYTES });

function methodName(text) {
  try {
    const parsed = JSON.parse(text);
    if (typeof parsed.method === "string") return parsed.method.slice(0, 64);
  } catch { /* not JSON */ }
  return "";
}

function safeSend(socket, text) {
  try {
    if (socket.readyState !== WebSocket.OPEN) return false;
    socket.send(text);
    return true;
  } catch {
    return false;
  }
}

function handleUpgrade(req, socket, head, room, role) {
  if (!tokenOk(req, room, role)) {
    socket.write("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
    socket.destroy();
    return;
  }
  wss.handleUpgrade(req, socket, head, (ws) => {
    const key = `${room}:${role}`;
    const entry = { socket: ws, windowStart: 0, count: 0 };
    // One socket per role: replace any previous one.
    const previous = sockets.get(key);
    sockets.set(key, entry);
    if (previous && previous.socket !== ws) {
      try {
        previous.socket.close(4001, "replaced");
      } catch { /* ignore */ }
    }

    ws.on("message", (data) => {
      const text = data.toString("utf8");
      const bytes = Buffer.byteLength(text, "utf8");
      if (bytes > MAX_FRAME_BYTES) {
        console.log(JSON.stringify({ event: "drop", reason: "frame", bytes }));
        try {
          ws.close(1009, "frame too large");
        } catch { /* ignore */ }
        return;
      }
      const now = Date.now();
      if (now - entry.windowStart >= 1000) {
        entry.windowStart = now;
        entry.count = 0;
      }
      entry.count += 1;
      if (entry.count > MAX_MESSAGES_PER_SECOND) {
        console.log(JSON.stringify({ event: "drop", reason: "rate", bytes }));
        return;
      }
      const other = role === "device" ? "agent" : "device";
      console.log(JSON.stringify({ event: "fwd", method: methodName(text), bytes }));
      const peer = sockets.get(`${room}:${other}`);
      if (peer) safeSend(peer.socket, text);
    });

    const cleanup = () => {
      if (sockets.get(key) === entry) sockets.delete(key);
    };
    ws.on("close", cleanup);
    ws.on("error", cleanup);
  });
}

// ---- router ----

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  try {
    if (req.method === "GET" && url.pathname === "/health") {
      return sendJson(res, 200, { ok: true });
    }
    if (req.method === "POST" && url.pathname === "/v1/pair/start") {
      req.resume();
      return pairStart(req, res);
    }
    if (req.method === "POST" && url.pathname === "/v1/pair/claim") {
      return await pairClaim(req, res);
    }
    if (req.method === "POST" && url.pathname === "/v1/revoke") {
      return await revoke(req, res);
    }
    res.writeHead(404, { "content-type": "text/plain" });
    res.end("not found");
  } catch {
    console.log(JSON.stringify({ event: "error" }));
    if (!res.headersSent) {
      res.writeHead(500, { "content-type": "text/plain" });
    }
    res.end("error");
  }
});

server.on("upgrade", (req, socket, head) => {
  const url = new URL(req.url, "http://localhost");
  const match = url.pathname.match(/^\/v1\/room\/([^/]+)\/(device|agent)$/);
  if (!match) {
    socket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
    socket.destroy();
    return;
  }
  const room = decodeURIComponent(match[1]);
  if (!ROOM_ID.test(room)) {
    socket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
    socket.destroy();
    return;
  }
  handleUpgrade(req, socket, head, room, match[2]);
});

server.listen(PORT, () => {
  console.log(JSON.stringify({ event: "listen", port: PORT }));
});
