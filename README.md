# MenteRelay

MenteRelay connects OpenMente Mobile to the learner’s desktop so they can take a class from their phone. The desktop remains the source of truth for lessons, grades and progress.

**In development.** You can [run a lesson locally](#try-it) today. The first release will support invited desktops.

[Delivery roadmap and next ticket](PLAN.md) · [Wire protocol](PROTOCOL.md) · [Contributing](AGENTS.md)

## Repository layout

| Path | Contents |
| --- | --- |
| [channel/](channel/) | Shared Rust channel, pairing, admission and integration tests |
| [tools/desktop/](tools/desktop/) | Rust loopback binaries, simulated device pair and synthetic grading |
| [tools/phone/](tools/phone/) | Synthetic phone grants and return proofs |
| [relay/src/](relay/src/) | TypeScript admission, traffic budgets and Worker room routing. [worker-entry.ts](relay/src/worker-entry.ts) is the runtime entry point. |
| [tools/local/](tools/local/) | Loopback adapters, synthetic identities, interactive demos and the local workerd launcher |
| [relay/tests/](relay/tests/) | Node tests and the isolated workerd check |
| [fixtures/](fixtures/) | Protocol examples shared by Rust and TypeScript |
| [scripts/](scripts/) | Repository checks |
| [docs/](docs/) | Architecture diagram and its FigureScript source |

The root Cargo and npm workspaces share one lockfile per ecosystem. Run commands from the repository root. Use `cargo test --locked -p menterelay-channel` for the reusable Rust library alone. The local binaries retain their names and build into `target/debug/`. Keep local adapters and test identities out of the Worker dependency graph.

For a Rust client in a sibling checkout, point the dependency at the channel crate. The repository root is a virtual workspace. The simulator package in `tools/desktop/` retains the `menterelay_lab` imports used by the existing commands.

```toml
[dependencies]
menterelay-channel = { path = "../mente-relay/channel" }
```

## Planned architecture

![The phone and desktop open outbound WebSockets to MenteRelay. The phone renders figures locally. The desktop authorizes the learner, runs grading, contacts the chosen AI provider and saves progress.](docs/architecture.svg)

Drawn with [FigureFactory](https://github.com/mixedbits/figure-factory) · [Edit the FigureScript](docs/architecture.figurescript)

### Follow an answer from phone to desktop

1. **Pair the phone.** The learner scans a one-time code and approves the device in the desktop app. The desktop associates that device with one learner.
2. **Connect both devices.** Each opens an outbound secure WebSocket (WSS). A TypeScript Worker checks admission and sends both connections to one Cloudflare Durable Object per desktop. The arrows show who starts each connection. Messages travel both ways.
3. **Send the answer.** The shared Rust channel encrypts the phone’s request. The room forwards it to the desktop. Only the endpoints hold the keys to lesson content. The relay can still observe connection metadata, timing and message sizes.
4. **Grade and save.** The Rust shell checks the paired device. The local mobile API checks learner access. The desktop grades the answer, using the learner’s chosen AI provider when needed, and saves progress with a receipt.
5. **Return feedback.** The phone receives the result through the same channel and renders figures locally with FigureFactory. If the connection drops after grading, the phone asks for the saved result using the same attempt ID.

The desktop must be awake and online for live lessons. The relay does not host a copy of the course.

## Run the local simulator relay

Use Node 24, stable Rust and OpenSSL 3 on PATH. From the repository root run `npm ci` and `npm run dev`. Leave it running until you finish testing. Stop it with Ctrl+C.

The command starts local workerd on an ephemeral loopback port. A synthetic Rust desktop and phone exercise pairing and interrupted receipt recovery through that Worker. Expect one grade. Once the check passes, the command writes a disposable public certificate to `target/simulator.der` and reports readiness on loopback port 8787. The TLS private key stays in memory. Never expose this development listener or use real credentials.

Follow the [mobile simulator instructions](https://github.com/mixedbits/open-mente-mobile#check-a-local-relay) after each restart. The certificate lasts one day. Only the local adapter answers the [readiness check](PROTOCOL.md#local-simulator-transport-mr16-preparation). To pair local debug clients, follow the [native preview setup](https://github.com/mixedbits/open-mente-mobile#local-desktop-preview) before starting the listener. Use only trusted sibling checkouts. This command executes scripts from both open-mente and open-mente-mobile.

```sh
npm run dev -- "ios:$IOS_ID" "android:$ANDROID_SERIAL"
```

Omit either target to run one. Each selected simulator gets its own disposable desktop and invitation over an app-private pipe. The Rust endpoints pair, reconnect and exchange one encrypted class preview from an isolated, synthetic OpenMente store. Look for **Received from local desktop** on each screen. Restart the command for another preview. This default mode uses disposable approvals.

### Full local lessons

![The desktop reads one learner’s lessons, encrypts the snapshot and sends it through the loopback Worker to a native reader.](docs/local-reader.svg)

[Edit the local architecture in FigureScript](docs/local-reader.figurescript)

The default preview stays synthetic. On a private development machine with explicit authorization from the desktop owner, use the following command for a read-only snapshot of the selected learner. Use only the intended simulator IDs and trusted sibling checkouts.

```sh
OM_LOCAL_CARD=lessons npm run dev -- "ios:$IOS_ID" "android:$ANDROID_SERIAL"
```

The gateway uses `OPENMENTE_HOME` or the default local home. It opens the SQLite database read-only, binds the launch to one learner, and selects text from active, ready and completed sessions in active classes. The desktop endpoint encrypts whole lessons up to a **1 MiB total**. A lesson that cannot fit is skipped and counted. Both endpoints must use the same [snapshot protocol](PROTOCOL.md#simulator-lesson-snapshot-mr18--mr20). Use `OM_LOCAL_CARD=read-only` for a single review card instead.

Keep the launcher running. The desktop watcher checks the active learner every two seconds. If the selected learner changes or becomes unavailable, the listener closes. The debug readers check the pinned local listener every three seconds and return to sample classes when it stops. These are best-effort simulator checks. A switch between polls can go undetected and a suspended app can take longer to clear. Stop the launcher and close the apps before handing the device to anyone else. Changes to lesson content require another launch. The preview never grades or writes to the study database.

The simulator crate uses rustls with ring for local TLS, tungstenite for WebSockets, libc for nonblocking pipe access and JNI for Android. Only the debug workflow links these bindings. The Worker still handles opaque packets.

### Remember local simulators

Use only on a private Mac with matching local debug builds. Start the simulators and confirm the selected learner first. The first command explicitly approves one installation per platform. Omit an unused target. To test against the synthetic single lesson, omit `OM_LOCAL_CARD=lessons` from both commands.

```sh
OM_LOCAL_CARD=lessons npm run dev -- --remember "ios:$IOS_ID" "android:$ANDROID_SERIAL"
```

Leave the launcher running. Close and reopen an approved app to fetch a new encrypted snapshot. After stopping the launcher with Ctrl+C, run this command in the same workspace to resume without entering device IDs.

```sh
OM_LOCAL_CARD=lessons npm run dev -- --resume
```

From a second terminal in the relay checkout, use `npm run dev -- --devices` to list approved platforms. Use `npm run dev -- --forget ios`, `--forget android` or `--forget all` to revoke access. Any change ends the current listener. Resume the remaining approvals. To replace or add an installation, forget the set and explicitly approve the intended set again. Use a new approval after reinstall, restore, a missing key or workspace changes. Concurrent trust edits fail closed. Retry after the other command finishes.

The simulator pipe replaces scanning a QR code in this local workflow. macOS Keychain holds the approved public keys, target selection and learner binding. iOS uses a device-only Keychain item and a separate installation marker excluded from backup. Android wraps its signing seed with an Android Keystore AES-GCM key and stores the ciphertext in the no-backup directory. The relay Worker sees no private keys. New Noise keys, invitations and grants are generated for each transfer. The local launcher checks revocation every two seconds. Polling can miss brief changes and suspended apps may clear later. Stop testing before sharing a device. Physical-device pairing and production recovery remain separate work.

## Try it

Run an authenticated lesson with a simulated phone and desktop in one Rust process. They connect through real loopback WebSockets and a TypeScript relay.

Use Node.js 24, npm and current stable Rust with Cargo. From the repository root run:

```sh
npm ci
npm run lesson
```

Type `approve` to pair the phone. Answer the question with one to three digits, or press Enter for 42. The phone disconnects just after grading, proves its identity again and resends the same attempt. The recovered receipt should match your answer and the desktop should report **one grading run**. The relay counts one scan, two returns, four encrypted packets and zero lab tickets.

### Other local checks

```sh
npm run admission
npm run pair
npm run return
npm run handoff
npm run demo
npm run demo -- --answer=40
npm run demo -- --drop-receipt
```

**Pair a simulated phone.** Run `npm run pair` and type `approve` within 30 seconds for Demo learner. Any other answer declines. The phone verifies a signed grant delivered over the encrypted channel. Both devices run in one Rust process with separate loopback sockets. The simulated scan stays in memory. Closing the command discards the pairing.

**Reconnect without another scan.** Run `npm run return` and type `approve` once. The simulated phone pairs, closes the pairing socket and reconnects with its saved grant. Look for “Phone reconnected. Desktop confirmed the encrypted session.” The pairing lasts only for this run.

**Switch phones.** Run `npm run handoff`. Type `approve` for the first phone. It reconnects using its saved credentials. Type `approve` to pair the second phone. At the next two prompts type `takeover` on behalf of the second phone, then `approve` on behalf of the desktop. Each of those last two prompts allows six seconds. Decline either one to keep the first phone connected and check that it can reuse its credentials.

**Desktop admission.** `npm run admission` starts a local verifier with a disposable test issuer. A separate Rust client generates a device key, obtains a signed pass and proves ownership over a WebSocket. The desktop registers a short-lived signed invitation. A second loopback socket simulates a scan. The desktop cancels it and the client checks that replay is denied. No real device or cloud account is needed.

**Original ticket demo.** The sample asks **What is 6 × 7?** The default answer is 42. Pass a one-to-three-digit answer to change it. The disconnect option closes both sockets after grading and before sending the receipt. The simulated phone reconnects with a fresh channel and repeats the same attempt. Look for **Desktop grading runs: 1**. Combine both options to retry an incorrect answer.

Only `npm run demo` uses disposable lab tickets. Each command starts a fresh relay on 127.0.0.1, uses disposable identities, then exits. The first build downloads dependencies. No cloud account, API key or real lesson is needed.

Run `npm test` for Rust tests, TypeScript checks, WebSocket tests and the disconnect demo. No external secrets are required. Read [the secrets policy](SECRETS.md) before contributing. See [AGENTS.md](AGENTS.md) for contribution conventions and [PROTOCOL.md](PROTOCOL.md) for the wire format.

### Local Worker and Durable Object

Run `npm run test:worker` to exercise the [Worker entry point](relay/src/worker.ts) inside local `workerd`. The test generates disposable identities and substitutes a room that counts lookups. All three signed roles must reach the expected room. Every rejected request must stop before lookup. This check opens no public listener, requires no cloud account and runs as part of `npm test`.

The pinned development tools are `workerd` for the runtime and `esbuild` for its TypeScript bundle. Neither is imported by the Worker. The [test configuration](relay/tests/worker-check.jsonc) references the test handler only. Run `npm run lesson:worker` for the same interactive lesson through a real local Worker and [Durable Object](relay/src/worker-room.ts). Run `npm run test:room` to check silent proof expiry, attachment recovery and two-phone handoff. The alarm test waits for an actual timeout.

The [runtime harness](tools/local/worker-harness.ts) starts workerd on a fresh loopback port. Only the local adapter maps loopback HTTP to a synthetic secure audience. The [Worker module](relay/src/worker-entry.ts) excludes this adapter. No service is deployed. Each room restores routing from its live socket attachments. Grading and receipt storage stay in the desktop process.

### Traffic limits and figure transfer

Run `npm run test:traffic` for a single local measurement through the Worker. A simulated desktop sends a 512 KiB SVG in encrypted chunks. After sending four chunks, the phone submits an answer before reading the figure. The check verifies the grade, compares the received SVG byte for byte, then stops acknowledging chunks to check the cutoff. Timings include local scheduling and encryption and do not predict hosted latency.

The [Worker limits](PROTOCOL.md#worker-traffic-limits-mr12) apply per socket and per desktop room. Reconnects share the room allowance. The relay stores counters instead of queued figure payloads. Run `node --test relay/tests/traffic.test.ts` after installation to exercise window resets, repeated desktop replacement and isolation between rooms.

### Revoke a phone or reset a room

Run `node --test relay/tests/revocation.test.ts` for a local Worker exercise with two phones and a second desktop. It renews the first desktop pass, removes one phone while it has three open sockets, withdraws the older pass and retires the room. It checks that the other phone can reuse its local key with a refreshed grant and the unrelated desktop remains online.

The [Worker controls](PROTOCOL.md#worker-revocation-and-rotation-mr13) require a proven desktop. The room stores bounded denial records across wake. Treat them as private operational data. Only the desktop decides who may study. The exercise uses synthetic frames and reports local timings. Client integration and hosted enforcement are pending.

### Pause admissions or stop sessions

Use the [operating procedure](OPERATIONS.md) to drain new admissions while lessons finish, stop existing sessions, or check a sleeping room. The local harness starts open at epoch 1. Run `npm run test:worker` and `node --test relay/tests/operations.test.ts relay/tests/worker-room.test.ts relay/tests/revocation.test.ts` to exercise the controls and privacy checks.

## Release readiness

The demo exercises encrypted pairing, reconnects and an in-memory grading receipt. The authenticated lesson uses signed admission, pairing and return. Session takeover runs on loopback with two simulated phones. Hosting, physical device support and durable desktop receipts are still pending. The protocol requires security review before a pilot. Keep the demo on loopback and use synthetic data only.

### Wired iPhone preview (MR17)

For a private Mac and a paired, unlocked development iPhone only. Install the matching OpenMente USB debug build first. Check the active desktop learner, connect the cable and use the physical UDID from Xcode.

```sh
OM_LOCAL_CARD=lessons npm run dev -- "iphone:$IPHONE_UDID"
```

This relaunches the app and sends a fresh read-only snapshot. This development-only reader hides its in-memory view while inactive. Return within one minute of the last successful check to resume after a fresh pinned connection check. Repeat the command after expiry, force quit, disconnect, learner changes or to refresh content. Stop with Ctrl+C. Opening the icon independently shows samples. No permanent phone approval, grading or writes. Requires macOS with Xcode command line tools and Python 3. USB sessions are independent of saved simulator approvals.
