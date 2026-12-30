// All sizes include the opcode and channel ID. Keep counts independent of application content.
export const limits = {
  upgrades: 24,
  sockets: 8,
  proofs: 4,
  room: { messages: 2048, bytes: 4 * 1024 * 1024, bulkMessages: 1536, bulkBytes: 3 * 1024 * 1024 },
  socket: { messages: 1024, bytes: 2 * 1024 * 1024, bulkMessages: 768, bulkBytes: 1536 * 1024 },
  chunk: 16384,
  small: 405,
  bulkSlots: 4,
  smallSlots: 8,
} as const;
const batch = { messages: 32, bytes: 65536, bulkMessages: 32, bulkBytes: 65536 };
type Counter = keyof typeof batch;
const counters = Object.keys(batch) as Counter[];
export type Usage = { window: number } & Record<Counter, number>;
type Ledger = Usage & { upgrades: number };
export interface BudgetStorage {
  get<T>(key: string): Promise<T | undefined>;
  put<T>(key: string, value: T): Promise<void>;
}
const minute = (now: number) => Math.floor(now / 60000);
export function emptyUsage(now: number): Usage {
  return { window: minute(now), messages: 0, bytes: 0, bulkMessages: 0, bulkBytes: 0 };
}

// Calls are serialized by the Durable Object. Reserve before forwarding. Losing an
// isolate can only reduce remaining capacity, never grant a second allowance.
export class RoomBudget {
  private store: BudgetStorage;
  private pool = emptyUsage(0);
  constructor(store: BudgetStorage) {
    this.store = store;
  }

  private async ledger(now: number): Promise<Ledger> {
    const saved = await this.store.get<Ledger>("traffic");
    return saved && saved.window === minute(now) ? saved : { ...emptyUsage(now), upgrades: 0 };
  }

  async admit(now: number) {
    const ledger = await this.ledger(now);
    if (ledger.upgrades >= limits.upgrades) return false;
    ledger.upgrades++;
    await this.store.put("traffic", ledger);
    return true;
  }

  async charge(socket: Usage, bytes: number, bulk: boolean, now: number) {
    if (socket.window !== minute(now)) Object.assign(socket, emptyUsage(now));
    if (this.pool.window !== minute(now)) this.pool = emptyUsage(now);
    const cost = { messages: 1, bytes, bulkMessages: bulk ? 1 : 0, bulkBytes: bulk ? bytes : 0 };
    if (counters.some((k) => socket[k] + cost[k] > limits.socket[k])) return false;
    if (counters.some((k) => this.pool[k] < cost[k])) {
      const ledger = await this.ledger(now);
      const next = { ...this.pool };
      for (const k of counters) {
        if (next[k] >= cost[k]) continue;
        const take = Math.min(batch[k], limits.room[k] - ledger[k]);
        next[k] += take;
        ledger[k] += take;
        if (next[k] < cost[k]) return false;
      }
      await this.store.put("traffic", ledger);
      this.pool = next;
    }
    for (const k of counters) {
      this.pool[k] -= cost[k];
      socket[k] += cost[k];
    }
    return true;
  }
}

type Direction = { sent: number; acked: number; bulk: number[] };
export type Flow = { toPhone: Direction; toDesktop: Direction };
const direction = (): Direction => ({ sent: 0, acked: 0, bulk: [] });
export function newFlow(): Flow {
  return { toPhone: direction(), toDesktop: direction() };
}

export function credit(flow: Flow, fromDesk: boolean, data: Uint8Array) {
  const op = data[0];
  if (op === 18) {
    if (data.length !== 21) return "invalid";
    const reverse = fromDesk ? flow.toDesktop : flow.toPhone;
    const ack = new DataView(data.buffer, data.byteOffset).getUint32(17);
    if (ack > reverse.sent) return "invalid";
    if (ack <= reverse.acked) return "duplicate";
    reverse.acked = ack;
    reverse.bulk = reverse.bulk.filter((sequence) => sequence > ack);
    return "forward";
  }
  if ((op !== 16 && op !== 17) || data.length < 34 || data.length > (op === 17 ? limits.chunk : limits.small))
    return "invalid";
  const lane = fromDesk ? flow.toPhone : flow.toDesktop;
  const outstanding = lane.sent - lane.acked;
  if (op === 17 ? lane.bulk.length >= limits.bulkSlots : outstanding - lane.bulk.length >= limits.smallSlots)
    return "full";
  lane.sent++;
  if (op === 17) lane.bulk.push(lane.sent);
  return "forward";
}
