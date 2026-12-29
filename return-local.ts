import { randomBytes } from "node:crypto";
import { WebSocket } from "ws";
import { deadlineMs, type verifyGrant } from "./admission.ts";

type Grant = NonNullable<Awaited<ReturnType<typeof verifyGrant>>>;
type Session = {
  phone: WebSocket;
  grant: Grant;
  id: Buffer;
  step: number;
  deadline: number;
  timer: ReturnType<typeof setTimeout>;
};

// One proven desktop owns the registration. No learner or channel private state here.
export class Returns {
  private desktop: WebSocket;
  private passId: string;
  private allowed?: string;
  private candidates = new Set<WebSocket>();
  private pending?: Session;
  private active?: Session;

  constructor(desktop: WebSocket, passId: string) {
    this.desktop = desktop;
    this.passId = passId;
    desktop.once("close", () => this.clear());
  }

  clear() {
    this.allowed = undefined;
    for (const phone of this.candidates) phone.terminate();
    this.candidates.clear();
    if (this.pending) this.end(this.pending);
    if (this.active) this.end(this.active);
  }

  private end(session: Session) {
    clearTimeout(session.timer);
    if (this.active === session) this.active = undefined;
    if (this.pending === session) {
      this.pending = undefined;
      if (this.desktop.readyState === WebSocket.OPEN)
        this.desktop.send(Buffer.concat([Buffer.from([12]), session.id]));
    }
    session.phone.terminate();
  }

  private eligible(grant: Grant) {
    return (
      this.desktop.readyState === WebSocket.OPEN &&
      this.passId === grant.passId &&
      this.allowed === grant.signing &&
      grant.valid()
    );
  }

  admit(grant: Grant) {
    if (!this.eligible(grant) || this.candidates.size >= 4) return null;
    return (phone: WebSocket) => {
      phone.on("error", () => phone.terminate());
      const challenge = grant.challenge();
      this.candidates.add(phone);
      const timer = setTimeout(() => phone.terminate(), deadlineMs);
      phone.once("close", () => {
        clearTimeout(timer);
        this.candidates.delete(phone);
        if (this.pending?.phone === phone) this.end(this.pending);
        if (this.active?.phone === phone) this.end(this.active);
      });
      let received = false;
      phone.on("message", async (data, binary) => {
        if (!binary || !Buffer.isBuffer(data)) return phone.terminate();
        if (this.pending?.phone === phone) return this.forward(phone, data);
        if (received) return phone.terminate();
        received = true;
        const valid = await challenge.prove(new Uint8Array(data)).catch(() => false);
        clearTimeout(timer);
        if (
          !this.candidates.delete(phone) ||
          !valid ||
          !this.eligible(grant) ||
          phone.readyState !== WebSocket.OPEN ||
          this.pending ||
          this.active
        )
          return phone.terminate();
        const id = randomBytes(16);
        const deadline = Math.min(grant.expiresMs, Date.now() + 15000);
        const session: Session = {
          phone,
          grant,
          id,
          step: 0,
          deadline,
          timer: setTimeout(() => this.end(session), Math.max(0, deadline - Date.now())),
        };
        this.pending = session;
        const offer = Buffer.concat([Buffer.from([9]), id]);
        this.desktop.send(Buffer.concat([offer, Buffer.from(grant.signing, "hex")]));
        phone.send(offer);
      });
      phone.send(challenge.nonce);
    };
  }

  control(frame: Buffer) {
    if (frame[0] !== 8) return this.forward(this.desktop, frame);
    if (frame.length !== 1 && frame.length !== 33) return this.desktop.terminate();
    const key = frame.length === 33 ? frame.toString("hex", 1) : undefined;
    // Registering a different key is not implicit takeover.
    if (key && this.allowed && this.allowed !== key) return this.desktop.send(Uint8Array.of(0));
    if (this.allowed !== key) {
      this.clear();
      this.allowed = key;
    }
    this.desktop.send(Uint8Array.of(8));
  }

  private forward(sender: WebSocket, frame: Buffer) {
    const s = this.pending;
    if (!s || frame.length < 17 || !s.id.equals(frame.subarray(1, 17))) return;
    const fromPhone = s.step % 2 === 0;
    const last = s.step === 3;
    const length = frame.length - 17;
    const validSize = s.step < 2 ? length > 0 && length <= 256 : length === (last ? 32 : 64);
    if (
      !validSize ||
      frame[0] !== (last ? 11 : 10) ||
      sender !== (fromPhone ? s.phone : this.desktop) ||
      !this.eligible(s.grant) ||
      s.phone.readyState !== WebSocket.OPEN ||
      Date.now() >= s.deadline
    )
      return this.end(s);
    s.step++;
    if (last) {
      clearTimeout(s.timer);
      this.pending = undefined;
      this.active = s;
      const expire = () => {
        if (this.active !== s) return;
        const remaining = s.grant.expiresMs - Date.now();
        if (remaining <= 0) return this.end(s);
        s.timer = setTimeout(expire, Math.min(remaining, 86400000));
      };
      expire();
    }
    (fromPhone ? this.desktop : s.phone).send(frame);
  }
}
