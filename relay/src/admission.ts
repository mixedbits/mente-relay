// Runtime-neutral admission checks. The deployment supplies the trust root and clock.
export const protocol = "menterelay.v1";
const utf8 = new TextEncoder();
export const passLabel = utf8.encode("menterelay/v1/service-pass\0");
export const proofLabel = utf8.encode("menterelay/v1/desktop-proof\0");
export const deadlineMs = 10_000;

export type Policy = {
  origin: string;
  issuer: CryptoKey;
  now: () => number;
  withdrawn: (passId: string) => boolean;
};

export function hex(bytes: Uint8Array) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function digest(bytes: Uint8Array<ArrayBuffer>) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

// Parsed fields are untrusted until admitDesktop verifies the issuer signature.
export function parseDesktopPass(authorization: string) {
  if (authorization.length !== 331 || !/^Bearer [0-9a-f]{324}$/.test(authorization)) return null;
  const bytes = Uint8Array.from(authorization.slice(7).match(/../g)!, (h) => parseInt(h, 16));
  if (bytes[0] !== 1 || bytes[1] !== 1) return null;
  const view = new DataView(bytes.buffer);
  const issued = view.getBigUint64(50);
  const expires = view.getBigUint64(58);
  if (expires <= issued || expires - issued > 90n * 86400n) return null;
  const passId = hex(bytes.slice(2, 18));
  return {
    issued,
    expires,
    passId,
    body: bytes.slice(0, 98),
    signature: bytes.slice(98),
    raw: bytes.slice(18, 50),
  };
}

export function proofInput(body: Uint8Array, nonce: Uint8Array) {
  if (body.length !== 98 || nonce.length !== 32) throw new RangeError("Invalid proof input length");
  return new Uint8Array([...proofLabel, ...body, ...nonce]);
}

export async function verifyParent(policy: Policy, authorization: string) {
  const parsed = parseDesktopPass(authorization);
  if (!parsed) return null;
  const { issued, expires, passId, body, signature, raw } = parsed;
  const valid = () => {
    const now = BigInt(Math.floor(policy.now() / 1000));
    return issued <= now && now < expires && !policy.withdrawn(passId);
  };
  if (!valid()) return null;
  const signed = new Uint8Array([...passLabel, ...body]);
  if (!(await crypto.subtle.verify("Ed25519", policy.issuer, signature, signed))) return null;
  const audience = await digest(utf8.encode(policy.origin));
  if (!audience.every((b, i) => b === body[66 + i])) return null;
  const key = await crypto.subtle.importKey("raw", raw, "Ed25519", false, ["verify"]);
  const room = hex(await digest(raw));
  if (!valid()) return null;
  return { room, passId, expiresMs: Number(expires) * 1000, valid, key, body, issued, expires };
}

export async function admitDesktop(policy: Policy, authorization: string) {
  const parent = await verifyParent(policy, authorization);
  if (!parent) return null;
  const { room, passId, expiresMs, valid, key, body } = parent;
  const nonce = crypto.getRandomValues(new Uint8Array(32));
  const proof = proofInput(body, nonce);
  const deadline = policy.now() + deadlineMs;
  let consumed = false;
  return {
    room,
    passId,
    expiresMs,
    nonce,
    async prove(signature: Uint8Array<ArrayBuffer>) {
      if (consumed) return false;
      consumed = true;
      if (signature.length !== 64 || policy.now() >= deadline) return false;
      return (
        (await crypto.subtle.verify("Ed25519", key, signature, proof)) && policy.now() < deadline && valid()
      );
    },
  };
}

export const invitationLabel = utf8.encode("menterelay/v1/invitation\0");

// Only the signed envelope travels through the relay. The phone checks the QR channel binding.
export const grantLabel = utf8.encode("menterelay/v1/phone-pass\0");
export const phoneProofLabel = utf8.encode("menterelay/v1/phone-proof\0");

export async function verifyChild(policy: Policy, authorization: string, role: 2 | 3) {
  if (authorization.length !== 751 || !/^Bearer [0-9a-f]{744}$/.test(authorization)) return null;
  const parent = await verifyParent(policy, authorization.slice(0, 331));
  if (!parent) return null;
  const envelope = Uint8Array.from(authorization.slice(7).match(/../g)!, (h) => parseInt(h, 16));
  const body = envelope.slice(162, 308);
  const view = new DataView(body.buffer);
  const issued = view.getBigUint64(130);
  const expires = view.getBigUint64(138);
  if (
    body[0] !== 1 ||
    body[1] !== role ||
    hex(body.slice(2, 18)) !== parent.passId ||
    hex(body.slice(34, 66)) !== parent.room ||
    !body.slice(66, 98).every((b, i) => b === parent.body[66 + i]) ||
    issued < parent.issued ||
    expires > parent.expires ||
    expires <= issued ||
    expires - issued > (role === 2 ? 300n : 30n * 86400n)
  )
    return null;
  const signed = new Uint8Array([...(role === 2 ? invitationLabel : grantLabel), ...body]);
  if (!(await crypto.subtle.verify("Ed25519", parent.key, envelope.slice(308), signed))) return null;
  const fingerprint = role === 2 ? hex(await digest(envelope)) : "";
  const valid = () => {
    const now = BigInt(Math.floor(policy.now() / 1000));
    return parent.valid() && issued <= now && now < expires;
  };
  if (!valid()) return null;
  return {
    room: parent.room,
    passId: parent.passId,
    id: hex(body.slice(18, 34)),
    expiresMs: Number(expires) * 1000,
    fingerprint,
    body,
    valid,
  };
}

export function verifyInvitation(policy: Policy, authorization: string) {
  return verifyChild(policy, authorization, 2);
}

export async function verifyGrant(policy: Policy, authorization: string) {
  const grant = await verifyChild(policy, authorization, 3);
  if (!grant) return null;
  const raw = grant.body.slice(98, 130);
  const key = await crypto.subtle.importKey("raw", raw, "Ed25519", false, ["verify"]);
  if (!grant.valid()) return null;
  return {
    room: grant.room,
    passId: grant.passId,
    expiresMs: grant.expiresMs,
    valid: grant.valid,
    signing: hex(raw),
    challenge() {
      const nonce = crypto.getRandomValues(new Uint8Array(32));
      const input = new Uint8Array([...phoneProofLabel, ...grant.body, ...nonce]);
      const deadline = policy.now() + deadlineMs;
      let used = false;
      return {
        nonce,
        async prove(signature: Uint8Array<ArrayBuffer>) {
          if (used) return false;
          used = true;
          return (
            signature.length === 64 &&
            policy.now() < deadline &&
            grant.valid() &&
            (await crypto.subtle.verify("Ed25519", key, signature, input)) &&
            policy.now() < deadline &&
            grant.valid()
          );
        },
      };
    },
  };
}

// The edge authenticates the route only. The room owns the socket challenge.
export async function verifiedRoom(policy: Policy, authorization: string): Promise<string | null> {
  if (authorization.length === 331) {
    const parent = await verifyParent(policy, authorization);
    return parent?.valid() ? parent.room : null;
  }
  if (authorization.length !== 751) return null;
  const offset = "Bearer ".length + 163 * 2;
  const role = authorization.slice(offset, offset + 2);
  if (role !== "02" && role !== "03") return null;
  const child = await verifyChild(policy, authorization, role === "02" ? 2 : 3);
  return child?.valid() ? child.room : null;
}
