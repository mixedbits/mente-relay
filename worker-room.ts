import {
  RoomBudget,
  limits,
  emptyUsage,
  credit,
  newFlow,
  type BudgetStorage,
  type Usage,
  type Flow,
} from "./traffic.ts";
import {
  deadlineMs,
  digest,
  hex,
  phoneProofLabel,
  proofInput,
  protocol,
  verifyChild,
  verifyParent,
} from "./admission.ts";
import { failure, mode, policyFor, type Bindings } from "./worker.ts";

// Only the hibernation API surface used by this adapter.
export interface Peer {
  readyState: number;
  send(bytes: Uint8Array): void;
  close(code: number): void;
  serializeAttachment(value: Attachment | null): void;
  deserializeAttachment(): Attachment | null;
}
declare const WebSocketPair: new () => { 0: Peer; 1: Peer };
export interface RoomState {
  acceptWebSocket(socket: Peer): void;
  getWebSockets(): Peer[];
  blockConcurrencyWhile<T>(operation: () => Promise<T>): Promise<T>;
  storage: BudgetStorage & {
    getAlarm(): Promise<number | null>;
    setAlarm(at: number): Promise<void>;
    deleteAlarm(): Promise<void>;
  };
}

type Denials = { retired: boolean; phones: string[]; parents: string[] };
type Base = {
  epoch: number;
  room: string;
  issuer: string;
  usage?: Usage;
  pass: string;
  expires: number;
  owner: string;
};
type Desktop = Base & {
  kind: "desktop";
  keys: string[];
  used: [string, number][];
  invite?: { id: string; fingerprint: string; expires: number };
};
type Proof = Base & {
  kind: "proof";
  phone: boolean;
  signing?: string;
  key: Uint8Array<ArrayBuffer>;
  input: Uint8Array<ArrayBuffer>;
  until: number;
};
type Scan = Base & { kind: "scan"; id: string; step: number };
type Phone = Base & {
  kind: "pending" | "active";
  id: string;
  key: string;
  step: number;
  takeover: boolean;
  flow?: Flow;
  until: number;
};
type Attachment = Desktop | Proof | Scan | Phone;
type Entry = { socket: Peer; state: Attachment };
const random = (size: number) => crypto.getRandomValues(new Uint8Array(size));
const decode = (s: string) => Uint8Array.from(s.match(/../g)!, (h) => parseInt(h, 16));
const packet = (op: number, id: string) => new Uint8Array([op, ...decode(id)]);
const deny = () => new Response(null, { status: 403 });

export class RelayRoom {
  private denied?: Denials;
  private budget: RoomBudget;
  private ctx: RoomState;
  private env: Bindings;
  constructor(ctx: RoomState, env: Bindings) {
    this.ctx = ctx;
    this.budget = new RoomBudget(ctx.storage);
    this.env = env;
  }
  protected count(_event: "scans" | "returns" | "packets" | "proofStops") {}

  private live(): Entry[] {
    const entries: Entry[] = [];
    for (const socket of this.ctx.getWebSockets()) {
      const state = socket.deserializeAttachment();
      if (state && socket.readyState === 1) entries.push({ socket, state });
    }
    return entries;
  }

  private drop(socket: Peer, code = 4002, notify = true) {
    const old = socket.deserializeAttachment();
    if (!old) return;
    socket.serializeAttachment(null);
    if (socket.readyState === 1) {
      socket.close(code);
      if (old.kind === "proof" && (code === 4003 || code === 4010)) this.count("proofStops");
    }
    if (old.kind === "desktop") {
      for (const item of this.live()) if (item.state.owner === old.owner) this.drop(item.socket, code, false);
    } else if (notify && (old.kind === "scan" || old.kind === "pending")) {
      const desktop = this.live().find((e) => e.state.kind === "desktop" && e.state.owner === old.owner);
      desktop?.socket.send(packet(old.kind === "scan" ? 7 : 12, old.id));
    }
  }

  private deadline(s: Attachment) {
    if (s.kind === "proof" || s.kind === "pending") return Math.min(s.until, s.expires);
    if (s.kind === "desktop" && s.invite) return Math.min(s.invite.expires, s.expires);
    return s.expires;
  }

  // One writer per room. Restore once on wake, including when no sockets survived.
  private async restore() {
    this.denied ??= (await this.ctx.storage.get<Denials>("denials")) ?? {
      retired: false,
      phones: [],
      parents: [],
    };
    return this.denied;
  }

  private blocked(pass: string) {
    return this.denied!.retired || this.denied!.parents.includes(pass) || this.env.WITHDRAWN.includes(pass);
  }

  private sweep() {
    const now = Date.now();
    const entries = this.live();
    const policy = mode(this.env);
    const desk = entries.find((e) => e.state.kind === "desktop")?.state;
    for (const { socket, state } of entries) {
      if (
        policy === "stop" ||
        state.epoch !== this.env.SESSION_EPOCH ||
        (policy === "drain" && state.kind !== "desktop" && state.kind !== "active")
      ) {
        this.drop(socket, 4010, policy === "drain" && state.epoch === this.env.SESSION_EPOCH);
        continue;
      }
      const signing =
        state.kind === "proof"
          ? state.signing
          : state.kind === "pending" || state.kind === "active"
            ? state.key
            : undefined;
      if (
        state.issuer !== this.env.ISSUER_PUBLIC_KEY ||
        this.blocked(state.pass) ||
        (signing && this.denied!.phones.includes(signing))
      ) {
        this.drop(socket, 4003);
        continue;
      }
      const dependent = state.kind !== "desktop" && (state.kind !== "proof" || state.phone);
      if (
        dependent &&
        (desk?.kind !== "desktop" ||
          desk.owner !== state.owner ||
          desk.room !== state.room ||
          ((state.kind === "active" || state.kind === "pending") && !desk.keys.includes(state.key)))
      ) {
        this.drop(socket, 4003, false);
        continue;
      }
      if (state.expires <= now) this.drop(socket);
      else if (
        state.kind === "desktop" &&
        state.invite &&
        (policy === "drain" || state.invite.expires <= now)
      ) {
        delete state.invite;
        socket.serializeAttachment(state);
      } else if (this.deadline(state) <= now) this.drop(socket);
    }
  }

  private async schedule() {
    const next = Math.min(...this.live().map((e) => this.deadline(e.state)));
    const prior = await this.ctx.storage.getAlarm();
    if (!Number.isFinite(next)) {
      if (prior !== null) await this.ctx.storage.deleteAlarm();
    } else if (prior !== next) await this.ctx.storage.setAlarm(next);
  }

  alarm() {
    return this.ctx.blockConcurrencyWhile(async () => {
      await this.restore();
      this.sweep();
      await this.schedule();
    });
  }

  private accept(state: Attachment, first: Uint8Array) {
    const pair = new WebSocketPair();
    this.ctx.acceptWebSocket(pair[1]);
    pair[1].serializeAttachment(state);
    pair[1].send(first);
    const init: ResponseInit & { webSocket: Peer } = {
      status: 101,
      webSocket: pair[0],
      headers: { "Sec-WebSocket-Protocol": protocol },
    };
    return new Response(null, init);
  }

  async fetch(request: Request) {
    // Only a private binding can reach this route. Never read a mode from the request.
    if (request.method === "POST" && request.url === "https://room.invalid/wake" && request.body === null) {
      await this.alarm();
      return new Response(null, { status: 204 });
    }
    const epoch = this.env.SESSION_EPOCH;
    const accepting = () => mode(this.env) === "open" && this.env.SESSION_EPOCH === epoch;
    if (!accepting() || request.headers.get("X-Relay-Epoch") !== String(epoch)) return failure(503);
    const auth = request.headers.get("authorization") ?? "";
    if (
      request.headers.get("upgrade") !== "websocket" ||
      request.headers.get("sec-websocket-protocol") !== protocol
    )
      return deny();
    const issuer = this.env.ISSUER_PUBLIC_KEY;
    const policy = await policyFor(this.env);
    const parent = auth.length === 331 ? await verifyParent(policy, auth) : null;
    const roleOffset = "Bearer ".length + 163 * 2;
    const role = auth.slice(roleOffset, roleOffset + 2) === "02" ? 2 : 3;
    const child = parent ? null : await verifyChild(policy, auth, role);
    if (!parent && !child) return deny();
    return this.ctx.blockConcurrencyWhile(async () => {
      await this.restore();
      this.sweep();
      if (!accepting()) return failure(503);
      if (issuer !== this.env.ISSUER_PUBLIC_KEY || this.blocked((parent ?? child)!.passId)) return deny();
      const admitted = await this.budget.admit(Date.now());
      this.sweep();
      if (!accepting()) return failure(503);
      const entries = this.live();
      if (
        !admitted ||
        entries.length >= limits.sockets ||
        entries.filter((e) => e.state.kind === "proof").length >= limits.proofs
      )
        return new Response(null, { status: 429, headers: { "Cache-Control": "no-store" } });
      const nonce = random(32);
      const until = Date.now() + deadlineMs;
      let response: Response;
      if (parent?.valid()) {
        response = this.accept(
          {
            kind: "proof",
            epoch,
            phone: false,
            issuer,
            room: parent.room,
            key: parent.body.slice(18, 50),
            input: proofInput(parent.body, nonce),
            owner: hex(random(16)),
            pass: parent.passId,
            expires: parent.expiresMs,
            until,
          },
          nonce,
        );
      } else if (child?.valid()) {
        const item = entries.find((e) => e.state.kind === "desktop");
        const d = item?.state;
        if (!item || d?.kind !== "desktop" || child.room !== d.room) return deny();
        const base = {
          issuer,
          epoch,
          room: child.room,
          owner: d.owner,
          pass: child.passId,
          expires: child.expiresMs,
        };
        if (role === 2) {
          const other = entries.find((e) => e.state.kind === "scan" && e.state.id === child.id);
          if (other) {
            this.drop(other.socket);
            return deny();
          }
          if (
            d.invite?.id !== child.id ||
            d.invite.fingerprint !== child.fingerprint ||
            d.invite.expires !== child.expiresMs
          )
            return deny();
          delete d.invite;
          item.socket.serializeAttachment(d);
          response = this.accept({ ...base, kind: "scan", id: child.id, step: 0 }, Uint8Array.of(5));
          item.socket.send(packet(5, child.id));
          this.count("scans");
        } else {
          const key = child.body.slice(98, 130);
          const signing = hex(await digest(key));
          if (!accepting()) return failure(503);
          if (this.denied!.phones.includes(signing) || !d.keys.includes(signing) || !child.valid())
            return deny();
          response = this.accept(
            {
              ...base,
              kind: "proof",
              phone: true,
              signing,
              key,
              until,
              input: new Uint8Array([...phoneProofLabel, ...child.body, ...nonce]),
            },
            nonce,
          );
          this.count("returns");
        }
      } else return deny();
      await this.schedule();
      return response;
    });
  }

  private async prove(socket: Peer, s: Proof, data: Uint8Array<ArrayBuffer>) {
    if (data.length !== 64) return this.drop(socket);
    const key = await crypto.subtle.importKey("raw", s.key, "Ed25519", false, ["verify"]);
    if (
      !(await crypto.subtle.verify("Ed25519", key, data, s.input)) ||
      Date.now() >= this.deadline(s) ||
      socket.readyState !== 1
    )
      return this.drop(socket);
    this.sweep();
    if (!socket.deserializeAttachment()) return;
    const entries = this.live();
    const old = entries.find((e) => e.state.kind === "desktop");
    const base = {
      epoch: s.epoch,
      issuer: s.issuer,
      room: s.room,
      owner: s.owner,
      expires: s.expires,
      pass: s.pass,
      usage: s.usage,
    };
    if (!s.phone) {
      if (old) this.drop(old.socket, 4001);
      socket.serializeAttachment({ ...base, kind: "desktop", keys: [], used: [] });
      socket.send(Uint8Array.of(1));
      return;
    }
    const signing = s.signing;
    if (
      !signing ||
      !old ||
      old.state.kind !== "desktop" ||
      old.state.owner !== s.owner ||
      !old.state.keys.includes(signing) ||
      entries.some((e) => e.state.kind === "pending")
    )
      return this.drop(socket);
    const takeover = entries.some((e) => e.state.kind === "active" && e.state.key !== signing);
    const id = hex(random(16));
    socket.serializeAttachment({
      ...base,
      kind: "pending",
      id,
      key: signing,
      step: 0,
      takeover,
      until: Date.now() + 15000,
    });
    const offer = packet(takeover ? 13 : 9, id);
    old.socket.send(new Uint8Array([...offer, ...s.key]));
    socket.send(offer);
  }

  private async control(socket: Peer, d: Desktop, data: Uint8Array, entries: Entry[]) {
    const op = data[0];
    const scan = entries.find((e) => e.state.kind === "scan");
    if (op === 4 && data.length === 1) {
      const clock = new Uint8Array(9);
      clock[0] = 4;
      new DataView(clock.buffer).setBigUint64(1, BigInt(Math.floor(Date.now() / 1000)));
      return socket.send(clock);
    }
    if (
      (op === 19 && data.length === 33) ||
      (op === 20 && data.length === 1) ||
      (op === 21 && data.length === 17)
    ) {
      const next = structuredClone(this.denied!);
      if (op === 20) next.retired = true;
      else {
        const list = op === 19 ? next.phones : next.parents;
        const id = op === 19 ? hex(await digest(data.slice(1))) : hex(data.slice(1));
        if (!list.includes(id)) {
          if (list.length >= 64) return socket.send(Uint8Array.of(0));
          list.push(id);
        }
      }
      await this.ctx.storage.put("denials", next);
      this.denied = next;
      d.keys = d.keys.filter((key) => !next.phones.includes(key));
      socket.serializeAttachment(d);
      // Clear candidates before acknowledging, even if the transport has a
      // close handshake outstanding. Self-withdrawal needs the reply first.
      if (op === 19) this.sweep();
      try {
        socket.send(Uint8Array.of(op));
      } finally {
        if (op !== 19) this.sweep();
      }
      return;
    }
    if (op === 2 && data.length === 57) {
      if (mode(this.env) !== "open") return socket.send(Uint8Array.of(0));
      const id = hex(data.slice(1, 17));
      const expires = Number(new DataView(data.buffer, data.byteOffset).getBigUint64(17)) * 1000;
      const now = Date.now();
      d.used = d.used.filter(([, end]) => end > now);
      if (
        d.invite ||
        scan ||
        expires <= now ||
        expires > Math.min(d.expires, now + 300000) ||
        d.used.length >= 16 ||
        d.used.some(([prior]) => id === prior)
      )
        return socket.send(Uint8Array.of(0));
      d.used.push([id, expires]);
      d.invite = { id, expires, fingerprint: hex(data.slice(25)) };
    } else if (op === 3 && data.length === 1) {
      delete d.invite;
      if (scan) this.drop(scan.socket, 4002, false);
    } else if (op === 8 && data.length === 1) {
      d.keys = [];
      for (const entry of entries) {
        const s = entry.state;
        if (s.kind === "active" || s.kind === "pending" || (s.kind === "proof" && s.phone))
          this.drop(entry.socket);
      }
    } else if ((op === 8 || op === 15) && data.length === 33) {
      const key = hex(await digest(data.slice(1)));
      if (this.denied!.phones.includes(key)) return socket.send(Uint8Array.of(0));
      if (!d.keys.includes(key)) {
        if (d.keys.length >= (op === 8 ? 1 : 2)) return socket.send(Uint8Array.of(0));
        d.keys.push(key);
      }
    } else if (op === 12 && data.length === 17) {
      const pending = entries.find((e) => e.state.kind === "pending" && e.state.id === hex(data.slice(1)));
      if (pending) this.drop(pending.socket);
      return;
    } else return this.drop(socket);
    socket.serializeAttachment(d);
    socket.send(Uint8Array.of(op));
  }

  private route(sender: Peer, data: Uint8Array) {
    const entries = this.live();
    const desk = entries.find((e) => e.state.kind === "desktop");
    if (!desk || desk.state.kind !== "desktop") return this.drop(sender);
    const op = data[0];
    const fromDesk = sender === desk.socket;
    if (fromDesk && ![6, 10, 11, 14, 16, 17, 18].includes(op))
      return this.control(sender, desk.state, data, entries);
    const id = hex(data.slice(1, 17));
    const target = entries.find(
      (e) => "id" in e.state && e.state.id === id && (fromDesk || e.socket === sender),
    );
    if (!target) return;
    const { socket, state: s } = target;
    if (s.kind === "proof" || s.kind === "desktop" || s.owner !== desk.state.owner) return;
    const receiver = fromDesk ? socket : desk.socket;
    const size = data.length - 17;
    if (s.kind === "active") {
      s.flow ??= newFlow();
      const result = credit(s.flow, fromDesk, data);
      if (result === "duplicate") return;
      if (result !== "forward") return this.drop(socket, result === "full" ? 4009 : 4002);
      socket.serializeAttachment(s);
      receiver.send(data);
      if (op !== 18) this.count("packets");
      return;
    }
    const scan = s.kind === "scan";
    const last = s.step === (scan ? 4 : 3);
    const expected = scan ? 6 : last ? (s.takeover ? 14 : 11) : 10;
    const direction = scan ? s.step === 1 || last : s.step % 2 === 1;
    const validSize =
      s.step < (scan ? 3 : 2)
        ? size > 0 && size <= 256
        : scan
          ? size === (last ? 388 : 144)
          : size === (last ? 32 : s.takeover ? 65 : 64);
    if (op !== expected || fromDesk !== direction || !validSize) return this.drop(socket);
    receiver.send(data);
    if (!last) {
      s.step++;
      socket.serializeAttachment(s);
    } else if (scan) this.drop(socket, 1000, false);
    else {
      socket.serializeAttachment({ ...s, kind: "active" });
      for (const e of entries) {
        if (e.state.kind === "active" || (e.state.kind === "proof" && e.state.phone))
          this.drop(e.socket, 4004);
      }
    }
  }

  webSocketMessage(socket: Peer, message: ArrayBuffer | string) {
    return this.ctx.blockConcurrencyWhile(async () => {
      await this.restore();
      this.sweep();
      const state = socket.deserializeAttachment();
      if (!state) return;
      try {
        if (typeof message === "string" || !message.byteLength || message.byteLength > limits.chunk) {
          this.drop(socket, 4008);
        } else {
          const data = new Uint8Array(message);
          const bulk = data[0] === 17 && (state.kind === "desktop" || state.kind === "active");
          const now = Date.now();
          state.usage ??= emptyUsage(now);
          if (
            (!bulk && data.length > limits.small) ||
            !(await this.budget.charge(state.usage, data.length, bulk, now))
          ) {
            this.drop(socket, 4008);
          } else {
            // A durable reservation may have crossed the admission deadline.
            if (
              mode(this.env) === "stop" ||
              state.epoch !== this.env.SESSION_EPOCH ||
              socket.readyState !== 1 ||
              this.deadline(state) <= Date.now()
            ) {
              this.sweep();
              await this.schedule();
              return;
            }
            socket.serializeAttachment(state);
            if (state.kind === "proof") await this.prove(socket, state, data);
            else {
              this.sweep();
              if (!socket.deserializeAttachment()) return;
              await this.route(socket, data);
              if (data[0] >= 16 && data[0] <= 18) return;
            }
          }
        }
      } catch {
        this.drop(socket);
      }
      await this.schedule();
    });
  }

  webSocketClose(socket: Peer) {
    return this.ctx.blockConcurrencyWhile(async () => {
      await this.restore();
      this.sweep();
      this.drop(socket);
      await this.schedule();
    });
  }
  webSocketError(socket: Peer) {
    return this.webSocketClose(socket);
  }
}
