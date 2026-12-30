// Local runtime fixture only. Never use this HTTP origin adapter for deployment.
import worker, { type Bindings } from "../../relay/src/worker.ts";
import { RelayRoom } from "../../relay/src/worker-room.ts";

export class LocalRoom extends RelayRoom {
  protected count(event: "scans" | "returns" | "packets" | "proofStops") {
    console.log("count " + event);
  }
}

export default {
  async fetch(request: Request, env: Bindings) {
    const url = new URL(request.url);
    if (url.hostname !== "127.0.0.1" || url.protocol !== "http:") return new Response(null, { status: 403 });
    if (
      request.method === "GET" &&
      request.url === url.origin + "/ready" &&
      !request.headers.has("upgrade") &&
      !request.headers.has("authorization") &&
      !request.headers.has("origin") &&
      request.body === null
    ) {
      return new Response(null, {
        status: 204,
        headers: { "X-MenteRelay": "v1", "Cache-Control": "no-store" },
      });
    }
    if (request.headers.get("sec-websocket-protocol") === "menterelay.lab.v1")
      console.log("count labTickets");
    const headers = new Headers(request.headers);
    headers.delete("host");
    const translated = new Request("https://relay.invalid" + url.pathname + url.search, {
      method: request.method,
      headers,
    });
    const response = await worker.fetch(translated, env);
    console.log(
      response.status === 101 || response.ok
        ? "count accepted"
        : response.status >= 500
          ? "count unavailable"
          : "count refused",
    );
    return response;
  },
};
