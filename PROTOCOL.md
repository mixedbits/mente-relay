# Local lab protocol

This test format is scoped to one local run. Production peers must reject the lab protocol.

1. The launcher generates two pairs of independent 32-byte random tickets. It passes their lowercase hex values and an ephemeral port to the simulator through stdin. One pair is reserved for reconnect. The endpoint process generates both device identities, a random room, an invitation and a shared secret locally. This simulates an out-of-band exchange.
2. Each client opens a WebSocket on the loopback root path with subprotocol `menterelay.lab.v1` and an Authorization bearer ticket. The adapter rejects unknown or used tickets, browser origins, other paths and wrong subprotocols. Each ticket selects one side of one pair. No pairing secret is sent to the relay.
3. The phone initiates Noise XKpsk3 for pairing and IK for resume using snow with 25519, ChaChaPoly and SHA256. The prologue concatenates ASCII `menterelay/lab-v1/phone-to-desktop`, a zero byte, the two-byte big-endian origin length, origin bytes (ws://127.0.0.1 and the port separated by a colon), 32 room bytes, and mode 1 plus 16 invitation bytes for pairing or mode 2 alone for resume. Handshake payloads are empty. Both endpoints check the expected peer key. On any mismatch discard the session.
4. Each binary WebSocket message contains one Noise packet. Maximum 65,531 bytes, reserving five bytes for future routing. Transport plaintext can occupy up to 65,515 bytes. Text and empty messages close the socket. The adapter drops the connection if the peer is absent or its send backlog exceeds 256 KiB. No offline queue.
5. A protected phone resume request precedes any lesson. The desktop sends the synthetic exercise. The phone sends a fixed attempt ID and answer. The desktop retains one result in memory. Repeating the ID and answer returns that receipt. Changing the answer under that ID fails. A process restart loses the fixture.

## Before any external pilot

Review signed desktop admission and implement phone admission, invitation consumption, device confirmation, channel binding, credential renewal, withdrawal, connection budgets and shutdown. Exercise mobile secure storage, desktop learner isolation and durable submission recovery. Review the protocol and implementation separately. Never expose the lab ticket endpoint as a production service.

## Desktop admission v1

[Shared layout example](fixtures/desktop-v1.txt) · [Rust check](src/admission.rs) · [TypeScript check](layout.test.ts)

The example uses synthetic byte sequences, an invalid domain and no signature. Tests append 64 zero bytes for parsing only. The issuer check must reject that input. Run `npm test` for both layout checks and the live loopback check with fresh signatures.

This is the first invite-only connection step. It is separate from the lab ticket protocol. The production transport stays disabled. The local test uses a fresh issuer and a loopback origin for each run.

1. **Desktop to edge.** Request a WebSocket upgrade on `/` with subprotocol `menterelay.v1` and exactly one Authorization header. Its value is `Bearer ` followed by 324 lowercase hexadecimal characters encoding a 162-byte pass. Reject other paths, query strings, browser origins, other subprotocols and ambiguous credentials. The expected relay origin is deployment configuration, never an incoming Host header.
2. **Edge check.** Verify the pass against a pinned Ed25519 issuer public key before looking up a room. Check audience, lifetime and withdrawal. Reject all failures uniformly. Compute the room as SHA-256 of the 32-byte desktop signing public key. An allowed pass alone does not establish ownership.
3. **Room to desktop.** Send a fresh random 32-byte challenge as a binary message. It belongs to this connection only. The desktop checks the pass body against its configured origin and own public key before signing.
4. **Desktop to room.** The first response must be one binary Ed25519 signature (64 bytes). Consume the challenge on the first attempt. Verify within 10 seconds, then recheck the deadline, socket, pass expiry and withdrawal before replacing any connection. A late close from the replaced socket cannot evict its successor.
5. **Local verification only.** The loopback adapter sends byte 1 after acceptance and the Rust smoke-test client closes. A replacement closes the previous connection with code 4001. The local adapter closes expired passes with 4002 and withdrawn passes with 4003. Withdrawal lasts until the local verifier exits. No lessons or phone traffic are enabled on this route.

| Offset | Bytes | Pass field |
| ---: | ---: | --- |
| 0 | 1 | Version 1 |
| 1 | 1 | Role 1 (desktop) |
| 2 | 16 | Random pass ID |
| 18 | 32 | Raw Ed25519 desktop public key |
| 50 | 8 | Issued at, unsigned big-endian Unix seconds |
| 58 | 8 | Expires at, same encoding |
| 66 | 32 | SHA-256 of the exact UTF-8 configured WebSocket origin, no trailing slash |
| 98 | 64 | Issuer signature |

The body is bytes 0 through 97. The issuer signs ASCII `menterelay/v1/service-pass`, one zero byte and the body. The desktop signs ASCII `menterelay/v1/desktop-proof`, one zero byte, the body and the challenge. No extra length prefixes. Trust relay time for validity. Require issued ≤ now < expires and a lifetime of at most 90 days. Reject unknown versions. A reconnect always needs a fresh proof.

This step does not authorize a learner or implement phone admission. The hosted adapter still needs connection budgets, active-session withdrawal, key rotation and a reviewed deployment configuration.
