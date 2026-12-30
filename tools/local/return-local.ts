import { randomBytes } from "node:crypto";
import { WebSocket } from "ws";
import { deadlineMs, type verifyGrant } from "../../relay/src/admission.ts";

type Grant = NonNullable<Awaited<ReturnType<typeof verifyGrant>>>;
type Session = {
  phone: WebSocket;
  grant: Grant;
  id: Buffer;
  takeover: boolean;
  step: number;
  deadline: number;
  timer: ReturnType<typeof setTimeout>;
};

// One proven desktop owns the registration. No learner or channel private state here.
export class Returns {
  private desktop: WebSocket;
  private stats: { packets: number };
  private passId: string;
  private allowed = new Set<string>();
  private candidates = new Set<WebSocket>();
  private pending?: Session;
  private active?: Session;

  constructor(desktop: WebSocket, passId: string, stats: { packets: number }) {
    this.stats = stats;
    this.desktop = desktop;
    this.passId = passId;
    desktop.once("close", () => this.clear());
  }

  clear() {
    this.allowed.clear();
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
      this.allowed.has(grant.signing) &&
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
        if (this.active?.phone === phone) return this.transport(phone, data);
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
          this.pending
        )
          return phone.terminate();
        const id = randomBytes(16);
        const deadline = Math.min(grant.expiresMs, Date.now() + 15000);
        const session: Session = {
          phone,
          grant,
          id,
          takeover: !!this.active && this.active.grant.signing !== grant.signing,
          step: 0,
          deadline,
          timer: setTimeout(() => this.end(session), Math.max(0, deadline - Date.now())),
        };
        this.pending = session;
        const offer = Buffer.concat([Buffer.from([session.takeover ? 13 : 9]), id]);
        this.desktop.send(Buffer.concat([offer, Buffer.from(grant.signing, "hex")]));
        phone.send(offer);
      });
      phone.send(challenge.nonce);
    };
  }

  control(frame: Buffer) {
    const op = frame[0];
    if (op === 16) return this.transport(this.desktop, frame);
    if (op === 12) {
      if (this.pending && this.pending.id.equals(frame.subarray(1))) this.end(this.pending);
      return;
    }
    if (op !== 8 && op !== 15) return this.forward(this.desktop, frame);
    if (op === 8 && frame.length === 1) this.clear();
    else {
      if (frame.length !== 33) return this.desktop.send(Uint8Array.of(0));
      const key = frame.toString("hex", 1);
      if (!this.allowed.has(key) && this.allowed.size >= (op === 8 ? 1 : 2))
        return this.desktop.send(Uint8Array.of(0));
      this.allowed.add(key);
    }
    this.desktop.send(Uint8Array.of(op));
  }

  // The endpoints own the ciphertext. Bind routing to both the live socket and channel ID.
  private transport(sender: WebSocket, frame: Buffer) {
    const active = this.active;
    if (!active || (sender !== this.desktop && sender !== active.phone)) return;
    if (!active.id.equals(frame.subarray(1, 17))) return;
    if (
      frame[0] !== 16 ||
      frame.length < 34 ||
      frame.length > 405 ||
      !this.eligible(active.grant) ||
      active.phone.readyState !== WebSocket.OPEN
    )
      return this.end(active);
    const target = sender === this.desktop ? active.phone : this.desktop;
    target.send(frame);
    this.stats.packets++;
  }

  private forward(sender: WebSocket, frame: Buffer) {
    const s = this.pending;
    if (!s || frame.length < 17 || !s.id.equals(frame.subarray(1, 17))) return;
    const fromPhone = s.step % 2 === 0;
    const last = s.step === 3;
    const length = frame.length - 17;
    const confirmationBytes = s.takeover ? 65 : 64;
    const acceptance = s.takeover ? 14 : 11;
    const validSize = s.step < 2 ? length > 0 && length <= 256 : length === (last ? 32 : confirmationBytes);
    if (
      !validSize ||
      frame[0] !== (last ? acceptance : 10) ||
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
      const previous = this.active;
      this.active = s;
      // A late proof or close must not replace the channel we just accepted.
      for (const candidate of this.candidates) candidate.terminate();
      this.candidates.clear();
      if (previous) {
        clearTimeout(previous.timer);
        previous.phone.close(4004, "Replaced");
      }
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
