import worker, { type Bindings } from "../src/worker.ts";
import { digest, grantLabel, hex, invitationLabel, protocol } from "../src/admission.ts";
import { issue, newIdentity } from "../../tools/local/fixture-issuer.ts";

const raw = async (key: CryptoKey) => new Uint8Array(await crypto.subtle.exportKey("raw", key));
function check(ok: boolean, category: string) {
  if (!ok) throw new Error(category);
}

export default {
  async test() {
    const issuer = await newIdentity();
    const desktop = await newIdentity();
    const publicKey = await raw(desktop.publicKey);
    const expectedRoom = hex(await digest(publicKey));
    const origin = "wss://relay.invalid";
    const root = "https://relay.invalid/";
    const now = Math.floor(Date.now() / 1000);
    const pass = await issue(issuer.privateKey, publicKey, origin, now - 10, now + 600);
    const auth = "Bearer " + pass.token;

    async function child(role: 2 | 3, edit?: (body: Uint8Array) => void) {
      const body = new Uint8Array(146);
      body.set([1, role]);
      body.set(pass.body.slice(2, 18), 2);
      body.set(crypto.getRandomValues(new Uint8Array(16)), 18);
      body.set(await digest(publicKey), 34);
      body.set(pass.body.slice(66), 66);
      body.set(await raw((await newIdentity()).publicKey), 98);
      const view = new DataView(body.buffer);
      view.setBigUint64(130, BigInt(now - 2));
      view.setBigUint64(138, BigInt(now + 120));
      edit?.(body);
      const label = role === 2 ? invitationLabel : grantLabel;
      const signature = await crypto.subtle.sign(
        "Ed25519",
        desktop.privateKey,
        new Uint8Array([...label, ...body]),
      );
      return auth + hex(body) + hex(new Uint8Array(signature));
    }
    const invite = await child(2);
    const grant = await child(3);
    let lookups = 0;
    let expectedAuth = "";
    const env: Bindings = {
      RELAY_MODE: "open",
      SESSION_EPOCH: 1,
      RELAY_ORIGIN: origin,
      ISSUER_PUBLIC_KEY: hex(await raw(issuer.publicKey)),
      WITHDRAWN: [],
      ROOMS: {
        getByName(name) {
          lookups++;
          check(name === expectedRoom, "wrong room");
          return {
            async fetch(req) {
              check(
                req.headers.get("authorization") === expectedAuth &&
                  req.headers.get("sec-websocket-protocol") === protocol &&
                  req.headers.get("upgrade") === "websocket" &&
                  req.headers.get("X-Relay-Epoch") === "1" &&
                  !req.headers.has("x-room") &&
                  !req.headers.has("cookie"),
                "wrong forwarding headers",
              );
              return new Response(null, { status: 204 });
            },
          };
        },
      },
    };
    function request(value = auth, url = root, edit?: (headers: Headers) => void, method = "GET") {
      const headers = new Headers({
        Authorization: value,
        Upgrade: "websocket",
        "Sec-WebSocket-Protocol": protocol,
        "X-Room": "ignored",
        "X-Relay-Epoch": "99",
        Cookie: "ignored",
      });
      edit?.(headers);
      return new Request(url, { headers, method });
    }
    async function deny(req: Request, bindings = env) {
      const before = lookups;
      const response = await worker.fetch(req, bindings);
      check(
        response.status === 403 && (await response.text()) === "" && lookups === before,
        "refusal reached a room or leaked detail",
      );
    }
    for (const value of [auth, invite, grant]) {
      expectedAuth = value;
      const before = lookups;
      const response = await worker.fetch(request(value), env);
      check(response.status === 204 && lookups === before + 1, "valid role failed");
      await deny(request(value), { ...env, WITHDRAWN: [pass.id] });
      await deny(request(value.slice(0, -1) + (value.endsWith("0") ? "1" : "0")));
      await deny(request(value, root, (h) => h.append("authorization", value)));
    }
    for (const url of [root + "room", root + "?id=1", "http://relay.invalid/", "https://other.invalid/"])
      await deny(request(auth, url));
    await deny(request(auth, root, undefined, "POST"));
    for (const header of ["authorization", "upgrade", "sec-websocket-protocol"])
      await deny(request(auth, root, (h) => h.delete(header)));
    for (const [name, value] of [
      ["connection", "close"],
      ["sec-websocket-version", "12"],
      ["upgrade", "h2c"],
      ["origin", "null"],
      ["host", "other.invalid"],
      ["sec-websocket-protocol", "menterelay.lab.v1"],
      ["sec-websocket-protocol", protocol + ", other"],
    ])
      await deny(request(auth, root, (h) => h.set(name, value)));
    for (const token of [
      await issue(issuer.privateKey, publicKey, origin, now - 100, now - 1),
      await issue(issuer.privateKey, publicKey, origin, now + 60, now + 120),
      await issue(issuer.privateKey, publicKey, "wss://other.invalid"),
      await issue((await newIdentity()).privateKey, publicKey, origin),
    ])
      await deny(request("Bearer " + token.token));
    for (const offset of [0, 1, 2, 34, 66])
      await deny(
        request(
          await child(2, (b) => {
            b[offset] ^= 1;
          }),
        ),
      );
    await deny(request(await child(3, (b) => new DataView(b.buffer).setBigUint64(138, BigInt(now - 1)))));
    await deny(request(await child(2, (b) => new DataView(b.buffer).setBigUint64(138, BigInt(now + 301)))));
    await deny(request(await child(3, (b) => new DataView(b.buffer).setBigUint64(138, BigInt(now + 601)))));
    await deny(request(await child(3, (b) => new DataView(b.buffer).setBigUint64(130, BigInt(now + 60)))));
    await deny(request(grant.slice(0, 333) + "04" + grant.slice(335)));
    await deny(request(auth.toUpperCase()));
    await deny(request(auth + "0"));
    await deny(request(auth), { ...env, WITHDRAWN: ["invalid"] });
    await deny(request(auth), { ...env, ISSUER_PUBLIC_KEY: "" });
    for (const invalid of ["ws://relay.invalid", origin + "/", origin + "/other", "invalid"])
      await deny(request(), { ...env, RELAY_ORIGIN: invalid });
    await deny(request(), { ...env, ISSUER_PUBLIC_KEY: hex(await raw((await newIdentity()).publicKey)) });
    expectedAuth = auth;
    check((await worker.fetch(request(), env)).status === 204, "issuer rotation failed");
    await deny(new Request("https://room.invalid/wake", { method: "POST" }));
    const beforePause = lookups;
    for (const override of [
      { RELAY_MODE: "drain" },
      { RELAY_MODE: "stop" },
      { RELAY_MODE: "invalid" },
      { SESSION_EPOCH: 0 },
      { SESSION_EPOCH: undefined },
    ]) {
      for (const credential of [auth, invite, grant]) {
        const response = await worker.fetch(request(credential), { ...env, ...override } as Bindings);
        check(
          response.status === 503 &&
            response.headers.get("cache-control") === "no-store" &&
            (await response.text()) === "" &&
            lookups === beforePause,
          "paused admission leaked or routed",
        );
      }
    }
    check((await worker.fetch(request(), env)).status === 204, "reopening failed");
    const unavailable = await worker.fetch(request(), {
      ...env,
      ROOMS: {
        getByName() {
          throw new Error("unavailable");
        },
      },
    });
    check(unavailable.status === 503, "room error escaped");
  },
};
