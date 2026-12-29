import { WebSocket } from "ws";
import type { verifyInvitation } from "./admission.ts";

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

  cancel() {
    const slot = this.slot;
    this.slot = undefined;
    if (!slot) return;
    clearTimeout(slot.timer);
    slot.phone?.terminate();
  }

  control(data: Buffer) {
    if (data.length === 1 && data[0] === 4) {
      const reply = Buffer.alloc(9);
      reply[0] = 4;
      reply.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000)), 1);
      return this.desktop.send(reply);
    }
    if (data.length === 1 && data[0] === 3) {
      this.cancel();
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
      phone.on("message", () => phone.terminate());
      this.desktop.send(Buffer.concat([Buffer.from([5]), Buffer.from(slot.id, "hex")]));
      phone.send(Uint8Array.of(5));
    };
  }
}
