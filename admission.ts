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

export async function admitDesktop(policy: Policy, authorization: string) {
  if (authorization.length !== 331 || !/^Bearer [0-9a-f]{324}$/.test(authorization)) return null;
  const bytes = Uint8Array.from(authorization.slice(7).match(/../g)!, (h) => parseInt(h, 16));
  if (bytes[0] !== 1 || bytes[1] !== 1) return null;
  const view = new DataView(bytes.buffer);
  const issued = view.getBigUint64(50);
  const expires = view.getBigUint64(58);
  if (expires <= issued || expires - issued > 90n * 86400n) return null;
  const passId = hex(bytes.slice(2, 18));
  const valid = () => {
    const now = BigInt(Math.floor(policy.now() / 1000));
    return issued <= now && now < expires && !policy.withdrawn(passId);
  };
  if (!valid()) return null;
  const body = bytes.slice(0, 98);
  const signed = new Uint8Array([...passLabel, ...body]);
  if (!(await crypto.subtle.verify("Ed25519", policy.issuer, bytes.slice(98), signed))) return null;
  const audience = await digest(utf8.encode(policy.origin));
  if (!audience.every((b, i) => b === bytes[66 + i])) return null;
  const raw = bytes.slice(18, 50);
  const key = await crypto.subtle.importKey("raw", raw, "Ed25519", false, ["verify"]);
  const room = hex(await digest(raw));
  if (!valid()) return null;
  const nonce = crypto.getRandomValues(new Uint8Array(32));
  const proof = new Uint8Array([...proofLabel, ...body, ...nonce]);
  const deadline = policy.now() + deadlineMs;
  let consumed = false;
  return {
    room,
    passId,
    expiresMs: Number(expires) * 1000,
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
