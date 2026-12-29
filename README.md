# MenteRelay

A local experiment for taking an OpenMente lesson on a phone while the desktop owns grading and progress.

Two simulated devices use real loopback WebSockets through a TypeScript relay. Rust handles the endpoint channels. One Rust process simulates both devices and their initial trust. The relay sees binary packets and reports totals.

## Try it

Use Node.js 24, npm and current stable Rust with Cargo. From the repository root run:

```sh
npm ci
npm run demo
npm run demo -- --answer=40
npm run demo -- --drop-receipt
```

The sample asks **What is 6 × 7?** The default answer is 42. Pass a one-to-three-digit answer to change it. The disconnect option closes both sockets after grading and before sending the receipt. The simulated phone reconnects with a fresh channel and repeats the same attempt. Look for **Desktop grading runs: 1**. Combine both options to retry an incorrect answer.

Each command starts a fresh relay on 127.0.0.1, uses disposable identities, then exits. The first build downloads dependencies. No cloud account, API key or real lesson is needed.

Run `npm test` for Rust tests, TypeScript checks, WebSocket tests and the disconnect demo. No external secrets are required. Read [the secrets policy](SECRETS.md) before contributing. See [AGENTS.md](AGENTS.md) for contribution conventions and [PROTOCOL.md](PROTOCOL.md) for the wire format.

## Scope

This is an unaudited lab. There is no native phone app, desktop integration, camera pairing, persistent receipt store or hosted service yet. The local adapter uses single-use tickets in place of production admission. Do not expose it to a network or enter private data.
