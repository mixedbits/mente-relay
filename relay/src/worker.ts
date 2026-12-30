import { protocol, verifiedRoom, type Policy } from "./admission.ts";

export type Bindings = {
  RELAY_MODE: "open" | "drain" | "stop";
  SESSION_EPOCH: number;
  RELAY_ORIGIN: string;
  ISSUER_PUBLIC_KEY: string;
  WITHDRAWN: string[];
  ROOMS: { getByName(name: string): { fetch(request: Request): Promise<Response> } };
};

export function mode(env: Bindings) {
  if (!Number.isSafeInteger(env.SESSION_EPOCH) || env.SESSION_EPOCH < 1) return "stop";
  return env.RELAY_MODE === "open" || env.RELAY_MODE === "drain" ? env.RELAY_MODE : "stop";
}

export const failure = (status: number) =>
  new Response(null, { status, headers: { "Cache-Control": "no-store" } });

function upgrade(request: Request, origin: string) {
  const url = new URL(origin);
  const headers = request.headers;
  const connection = headers.get("connection");
  // The runtime handles the HTTP upgrade. Reject contradictory handshake fields if exposed.
  if (
    connection !== null &&
    !connection
      .toLowerCase()
      .split(",")
      .some((value) => value.trim() === "upgrade")
  )
    return null;
  if (headers.has("sec-websocket-version") && headers.get("sec-websocket-version") !== "13") return null;
  if (
    url.protocol !== "wss:" ||
    origin !== url.origin ||
    request.url !== "https://" + url.host + "/" ||
    (headers.has("host") && headers.get("host")?.toLowerCase() !== url.host) ||
    request.method !== "GET" ||
    request.body !== null ||
    headers.has("origin") ||
    headers.get("upgrade")?.toLowerCase() !== "websocket" ||
    headers.get("sec-websocket-protocol") !== protocol
  )
    return null;
  // Fetch combines repeated Authorization values. The exact bearer grammar rejects lists.
  return headers.get("authorization");
}

// Only cache the public verification key. Read withdrawals on each request.
let pinned: { hex: string; key: CryptoKey } | undefined;

export async function policyFor(env: Bindings): Promise<Policy> {
  const key = env.ISSUER_PUBLIC_KEY;
  if (
    typeof key !== "string" ||
    !/^[0-9a-f]{64}$/.test(key) ||
    !Array.isArray(env.WITHDRAWN) ||
    !env.WITHDRAWN.every((id) => typeof id === "string" && /^[0-9a-f]{32}$/.test(id))
  )
    throw new Error("Invalid admission configuration");
  let issuer = pinned?.hex === key ? pinned.key : undefined;
  if (!issuer) {
    const bytes = Uint8Array.from(key.match(/../g)!, (pair) => parseInt(pair, 16));
    issuer = await crypto.subtle.importKey("raw", bytes, "Ed25519", false, ["verify"]);
    pinned = { hex: key, key: issuer };
  }
  const withdrawn = new Set(env.WITHDRAWN);
  return { issuer, origin: env.RELAY_ORIGIN, now: Date.now, withdrawn: (id) => withdrawn.has(id) };
}

export default {
  async fetch(request: Request, env: Bindings): Promise<Response> {
    if (mode(env) !== "open") return failure(503);
    const epoch = env.SESSION_EPOCH;
    let room: string | null;
    let auth: string | null;
    try {
      auth = upgrade(request, env.RELAY_ORIGIN);
      if (!auth || (auth.length !== 331 && auth.length !== 751)) return failure(403);
      room = await verifiedRoom(await policyFor(env), auth);
      if (!room) return failure(403);
    } catch {
      return failure(403);
    }
    try {
      if (mode(env) !== "open" || epoch !== env.SESSION_EPOCH) return failure(503);
      const internal = new Request(request.url, {
        headers: {
          Upgrade: "websocket",
          "Sec-WebSocket-Protocol": protocol,
          Authorization: auth,
          "X-Relay-Epoch": String(epoch),
        },
      });
      return await env.ROOMS.getByName(room).fetch(internal);
    } catch {
      return failure(503);
    }
  },
};
