import { digest, grantLabel, invitationLabel } from "../../relay/src/admission.ts";
import { issue, newIdentity } from "../local/fixture-issuer.ts";

export async function fixture(issuer: CryptoKey, origin: string, now: number, identity?: CryptoKeyPair) {
  const key = identity ?? (await newIdentity());
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", key.publicKey));
  const pass = await issue(issuer, raw, origin, now, now + 600);
  const sign = async (data: Uint8Array<ArrayBuffer>) =>
    Buffer.from(await crypto.subtle.sign("Ed25519", key.privateKey, data));
  async function invitation(edit?: (body: Buffer) => void, label = invitationLabel) {
    const body = Buffer.alloc(146);
    body.set([1, 2]);
    body.set(pass.body.slice(2, 18), 2);
    body.set(crypto.getRandomValues(new Uint8Array(16)), 18);
    body.set(await digest(raw), 34);
    body.set(pass.body.slice(66), 66);
    body.set(crypto.getRandomValues(new Uint8Array(32)), 98);
    body.writeBigUInt64BE(BigInt(now), 130);
    body.writeBigUInt64BE(BigInt(now + 300), 138);
    edit?.(body);
    const signature = await sign(new Uint8Array([...label, ...body]));
    const envelope = Buffer.concat([Buffer.from(pass.token, "hex"), body, signature]);
    const frame = Buffer.concat([
      Buffer.from([2]),
      body.subarray(18, 34),
      body.subarray(138),
      await digest(new Uint8Array(envelope)),
    ]);
    return { frame, body, auth: "Bearer " + envelope.toString("hex") };
  }
  return { invitation, pass, sign, key };
}

export async function phoneFor(desktop: Awaited<ReturnType<typeof fixture>>, identity?: CryptoKeyPair) {
  const phone = identity ?? (await newIdentity());
  const raw = Buffer.from(await crypto.subtle.exportKey("raw", phone.publicKey));
  const grant = await desktop.invitation((body) => {
    body[1] = 3;
    body.set(raw, 98);
  }, grantLabel);
  async function sign(nonce: Uint8Array) {
    const input = Buffer.concat([Buffer.from("menterelay/v1/phone-proof\0"), grant.body, nonce]);
    return new Uint8Array(await crypto.subtle.sign("Ed25519", phone.privateKey, input));
  }
  return { phone, desktop, grant, raw, sign };
}
