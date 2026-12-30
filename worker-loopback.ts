// Local runtime fixture only. Never use this HTTP origin adapter for deployment.
import worker, { type Bindings } from "./worker.ts";
import { RelayRoom } from "./worker-room.ts";

export class LocalRoom extends RelayRoom {
  protected count(event: "scans" | "returns" | "packets") {
    console.log("count " + event);
  }
}

export default {
  fetch(request: Request, env: Bindings) {
    const url = new URL(request.url);
    if (url.hostname !== "127.0.0.1" || url.protocol !== "http:") return new Response(null, { status: 403 });
    if (request.headers.get("sec-websocket-protocol") === "menterelay.lab.v1")
      console.log("count labTickets");
    const headers = new Headers(request.headers);
    headers.delete("host");
    const translated = new Request("https://relay.invalid" + url.pathname + url.search, {
      method: request.method,
      headers,
    });
    return worker.fetch(translated, env);
  },
};
