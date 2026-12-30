import { WebSocket } from "ws";
import type { verifyInvitation } from "../../relay/src/admission.ts";

type Scan = NonNullable<Awaited<ReturnType<typeof verifyInvitation>>>;

// One pending scan per proven socket. Never touch an established lesson connection.
export class Invitations {
  private slot?: {
    id: string;
    fingerprint: string;
    expiresMs: number;
    timer: ReturnType<typeof setTimeout>;
    phone?: WebSocket;
    claimed: boolean;
    step: number;
  };
  // Retain only unexpired IDs, bounded even if the desktop loops.
  private registered = new Map<string, number>();
  private desktop: WebSocket;
  private passId: string;
  private expiresMs: number;

  constructor(desktop: WebSocket, passId: string, expiresMs: number) {
    this.desktop = desktop;
    this.passId = passId;
    this.expiresMs = expiresMs;
    desktop.once("close", () => this.cancel());
  }

  cancel(notify = true) {
    const slot = this.slot;
    this.slot = undefined;
    if (!slot) return;
    clearTimeout(slot.timer);
    if (notify && slot.phone && this.desktop.readyState === WebSocket.OPEN)
      this.desktop.send(Buffer.concat([Buffer.from([7]), Buffer.from(slot.id, "hex")]));
    slot.phone?.terminate();
  }

  private forward(sender: WebSocket, frame: Buffer) {
    const slot = this.slot;
    if (!slot?.phone) return;
    if (frame.length < 17 || frame[0] !== 6) return this.cancel();
    if (frame.toString("hex", 1, 17) !== slot.id) return;
    const fromPhone = slot.step === 0 || slot.step === 2 || slot.step === 3;
    const target = fromPhone ? this.desktop : slot.phone;
    const size = frame.length - 17;
    const valid = slot.step < 3 ? size > 0 && size <= 256 : size === (slot.step === 3 ? 144 : 388);
    if (
      !valid ||
      sender !== (fromPhone ? slot.phone : this.desktop) ||
      target.readyState !== WebSocket.OPEN ||
      Date.now() >= slot.expiresMs
    )
      return this.cancel();
    slot.step++;
    target.send(frame);
    if (slot.step === 5) {
      clearTimeout(slot.timer);
      this.slot = undefined;
      slot.phone.close(1000);
    }
  }

  control(data: Buffer) {
    if (data[0] === 6) return this.forward(this.desktop, data);
    if (data.length === 1 && data[0] === 4) {
      const reply = Buffer.alloc(9);
      reply[0] = 4;
      reply.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000)), 1);
      return this.desktop.send(reply);
    }
    if (data.length === 1 && data[0] === 3) {
      this.cancel(false);
      return this.desktop.send(data);
    }
    if (data.length !== 57 || data[0] !== 2 || this.slot) return this.desktop.terminate();
    const expiresMs = Number(data.readBigUInt64BE(17)) * 1000;
    const remaining = expiresMs - Date.now();
    if (remaining <= 0 || remaining > 300000 || expiresMs > this.expiresMs) return this.desktop.terminate();
    const id = data.toString("hex", 1, 17);
    const now = Date.now();
    for (const [prior, end] of this.registered) if (end <= now) this.registered.delete(prior);
    if (this.registered.has(id) || this.registered.size >= 128) return this.desktop.send(Uint8Array.of(0));
    this.registered.set(id, expiresMs);
    this.slot = {
      id,
      fingerprint: data.toString("hex", 25),
      expiresMs,
      claimed: false,
      step: 0,
      timer: setTimeout(() => this.cancel(), remaining),
    };
    this.desktop.send(Uint8Array.of(2));
  }

  // No await between comparing the registration and consuming it.
  claim(scan: Scan) {
    const slot = this.slot;
    if (
      !slot ||
      this.desktop.readyState !== WebSocket.OPEN ||
      this.passId !== scan.passId ||
      slot.id !== scan.id ||
      slot.fingerprint !== scan.fingerprint ||
      slot.expiresMs !== scan.expiresMs ||
      Date.now() >= slot.expiresMs
    )
      return null;
    if (slot.claimed) {
      this.cancel();
      return null;
    }
    slot.claimed = true;
    return (phone: WebSocket) => {
      phone.on("error", () => phone.terminate());
      if (this.slot !== slot) return phone.terminate();
      slot.phone = phone;
      phone.once("close", () => {
        if (this.slot === slot) this.cancel();
      });
      phone.on("message", (data, binary) => {
        if (this.slot !== slot) return;
        if (!binary || !Buffer.isBuffer(data)) return this.cancel();
        this.forward(phone, data);
      });
      this.desktop.send(Buffer.concat([Buffer.from([5]), Buffer.from(slot.id, "hex")]));
      phone.send(Uint8Array.of(5));
    };
  }
}
