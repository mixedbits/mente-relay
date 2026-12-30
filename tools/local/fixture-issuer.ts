// Test issuer only. No keys are loaded or persisted.
import { digest, hex, passLabel } from "../../relay/src/admission.ts";
export const newIdentity = () => crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"]);
export async function issue(
  issuer: CryptoKey,
  desktop: Uint8Array,
  origin: string,
  issued = Math.floor(Date.now() / 1000),
  expires = issued + 60,
) {
  if (desktop.length !== 32) throw new Error("Invalid fixture key length");
  const body = new Uint8Array(98);
  body.set([1, 1]);
  body.set(crypto.getRandomValues(new Uint8Array(16)), 2);
  body.set(desktop, 18);
  const view = new DataView(body.buffer);
  view.setBigUint64(50, BigInt(issued));
  view.setBigUint64(58, BigInt(expires));
  body.set(await digest(new TextEncoder().encode(origin)), 66);
  const signature = await crypto.subtle.sign("Ed25519", issuer, new Uint8Array([...passLabel, ...body]));
  return { token: hex(body) + hex(new Uint8Array(signature)), body, id: hex(body.slice(2, 18)) };
}
