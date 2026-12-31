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

[Shared layout example](fixtures/desktop-v1.txt) · [Rust check](channel/src/admission.rs) · [TypeScript check](relay/tests/layout.test.ts)

The example uses synthetic byte sequences, an invalid domain and no signature. Tests append 64 zero bytes for parsing only. The issuer check must reject that input. Run `npm test` for both layout checks and the live loopback check with fresh signatures.

This is the first invite-only connection step. It is separate from the lab ticket protocol. The production transport stays disabled. The local test uses a fresh issuer and a loopback origin for each run.

1. **Desktop to edge.** Request a WebSocket upgrade on `/` with subprotocol `menterelay.v1` and exactly one Authorization header. Its value is `Bearer ` followed by 324 lowercase hexadecimal characters encoding a 162-byte pass. Reject other paths, query strings, browser origins, other subprotocols and ambiguous credentials. The expected relay origin is deployment configuration, never an incoming Host header.
2. **Edge check.** Verify the pass against a pinned Ed25519 issuer public key before looking up a room. Check audience, lifetime and withdrawal. Reject all failures uniformly. Compute the room as SHA-256 of the 32-byte desktop signing public key. An allowed pass alone does not establish ownership.
3. **Room to desktop.** Send a fresh random 32-byte challenge as a binary message. It belongs to this connection only. The desktop checks the pass body against its configured origin and own public key before signing.
4. **Desktop to room.** The first response must be one binary Ed25519 signature (64 bytes). Consume the challenge on the first attempt. Verify within 10 seconds, then recheck the deadline, socket, pass expiry and withdrawal before replacing any connection. A late close from the replaced socket cannot evict its successor.
5. **Local verification only.** The loopback adapter sends byte 1 after acceptance and the Rust smoke-test client can request an invitation. A replacement closes the previous connection with code 4001. The local adapter closes expired passes with 4002 and withdrawn passes with 4003. Withdrawal lasts until the local verifier exits. Pending scans use separate sockets. Only a confirmed phone channel can carry [lesson packets](#authenticated-lesson-mr09).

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

## Phone admission v1

**Local scope (MR07).** Loopback supports a simulated scan, desktop approval, encrypted delivery of a signed grant and one return. The [handoff extension](#local-session-handoff-mr08) adds a second simulated phone. The loopback ticket format stays separate.

### Envelope

Use the same upgrade constraints as [desktop admission](#desktop-admission-v1), except that the bearer value contains exactly 744 lowercase hex characters. Decode once into a 372-byte envelope, with no padding or trailing data.

| Absolute offset | Bytes | Value |
| ---: | ---: | --- |
| 0 | 162 | Complete issuer-signed desktop service pass |
| 162 | 1 | Version 1 |
| 163 | 1 | Role 2 for an invitation or 3 for a returning phone |
| 164 | 16 | Parent service pass ID |
| 180 | 16 | Random invitation or grant ID, fresh on every issue |
| 196 | 32 | Room, SHA-256 of the parent desktop signing public key |
| 228 | 32 | Relay audience digest, as in the parent |
| 260 | 32 | Invitation binds the desktop channel public key by SHA-256. Returning grant contains the raw phone Ed25519 public key |
| 292 | 8 | Issued at, unsigned big-endian Unix seconds |
| 300 | 8 | Exclusive expiry, same encoding |
| 308 | 64 | Desktop Ed25519 signature |

The child body is bytes 162–307. The desktop signs the role label, one zero byte and the child body. Labels are ASCII `menterelay/v1/invitation` and `menterelay/v1/phone-pass` respectively. Never reuse a pass ID for a different parent. A child must be entirely within its parent's validity interval. Cap invitations at 300 seconds and phone grants at 30 days. The verifier uses its own time. The desktop uses the admitted room's time as an issuance hint and independently enforces a monotonic five-minute invitation deadline. Restart cancels unfinished invitations.

### Who checks what

1. **Edge, before room lookup.** Require the exact encoding, version and role. Validate the parent with the configured issuer, audience, time and withdrawal list. Derive the room from the verified parent. Check the child's signature, parent ID, room, audience, lifetime and applicable admission limits. Refuse any mismatch with the same generic denial. Never accept a caller-supplied room route.
2. **Room, before forwarding.** Require the same active, proven desktop identity with a valid service pass. Recheck expiry and withdrawal on admission. Allow only an open invitation ID or an allowed phone signing key. Keep live routes transient. The Worker persists traffic counters and denial records separately. The room cannot approve pairing or select a learner.
3. **Desktop, before data.** Verify the paired channel identity and its binding to the signing key and learner in the local record. Require the current learner and fresh authenticated post-handshake confirmation. No lesson data or side effects during handshakes. Authorize every operation separately.

### First pairing

- The desktop registers one open invitation with the room. The in-app QR contains the signed envelope, 32-byte desktop channel public key and a fresh 32-byte pairing secret. Only the envelope goes to the relay. Verify the channel key digest against the invitation before using it. Do not log the QR, use a URL or upload it to an image service.
- The room claims the invitation once before forwarding. The desktop independently allows a single handshake. Concurrent competing claims cancel the invitation. Expiry, cancellation, a failed handshake, a learner switch or a restart requires a new invitation. No previous connection is displaced.
- Use the shared Rust pairing channel with empty handshake payloads. Bind the room, role, origin, version and invitation ID to the session. Confirm both phone keys inside the protected session. The desktop shell requires local confirmation for the displayed learner. See the [local pairing flow](#local-pairing-mr06) for the simulator confirmation and transcript binding.
- Save both phone keys and learner together before issuing a returning grant over the protected channel. Publish only the allowed signing key to the room. A missing grant requires a new pairing. Make incomplete records removable.

### Return and handoff

For role 3 only, the room sends a fresh 32-byte challenge. Within ten seconds the phone replies with a 64-byte Ed25519 signature over ASCII `menterelay/v1/phone-proof`, a zero byte, the child body and the challenge. Consume the challenge on the first response. The phone checks the grant against its own key, saved desktop and configured origin before signing. Validate proof with the allowed signing key. Reject failed, late or duplicate replies.

After proof, the room offers a pending channel to the desktop for up to 15 seconds. Run the resume handshake with empty payloads. Wait for the first authenticated transport message and verify device binding before accepting. The existing phone remains active on failure. The same verified phone can replace its own session. A different phone requires explicit takeover and desktop approval. Ignore stale channel messages and late closes.

### Rotation and recovery

- **Routine renewal.** Start replacing a 90-day service pass at least 30 days before expiry. Keep both parents valid for the same desktop key until the older one expires. A room accepts a valid child under either verified parent for that key. Refresh the grant after seven days or immediately on parent change, whichever comes first. Deliver it through the authenticated channel and persist it before discarding the old grant. If the old pass expires before contact, pair again. No grace after expiry.
- **Removal and withdrawal.** Revoke a phone at the desktop first and terminate its channel. Remove its signing key from the room. A withdrawn parent immediately invalidates its descendants, even during overlap. For a compromised desktop retire the room and all its parent passes. A new desktop key means a new room and fresh pairing. MR13 measures local enforcement. Hosted timing requires a later pilot.

| Condition | Phone behavior |
| --- | --- |
| Desktop offline, transport lost or temporary refusal | Show Reconnecting or Computer unavailable with a bounded retry. Keep credentials. |
| Competing active phone | Show In use on another phone. Offer takeover. A displaced phone waits for user action. |
| Invitation failed or expired | Offer Scan a new code. Never reuse the old invitation. |
| Expired or removed pairing | Offer Pair again. An unauthenticated relay message cannot delete device keys. |
| Learner switched | Hide lesson content, clear drafts and pause until the original learner returns. |

### Review record

MR04 contract walkthrough, before implementation. Traced parent expiry during renewal, simultaneous scans, a replacement that never confirms, and a refusal after a learner switch. The contract now bounds child lifetime, consumes competing invitations, preserves the live connection until approval and keeps local keys on relay refusal. A reconnect after all valid passes expire deliberately requires pairing again. This is a design self-review. Separate implementation review and platform testing remain required before pilot access.

MR04 fixture implementation review. Checked the [unsigned bodies](fixtures/phone-v1.txt) against offsets relative to byte 162 and traced the [case table](fixtures/phone-cases.txt) through the [Rust](channel/tests/phone_layout.rs) and [TypeScript](relay/tests/phone-layout.test.ts) tests. Each row selects a body, expected role and verifier time, then optionally replaces one byte at a decimal body offset. Both tests use synthetic endpoint keys for the binding check. The relay never receives the QR channel key. These tests exercise layout and time boundaries only. Signature verification, concurrent claims and transport behavior still need implementation and review.


### Local invitation controls (MR05)

The v1 desktop challenge and acceptance stay unchanged. After acceptance, each control is one binary message with a one-byte opcode. Integers are unsigned big-endian. Only the proven desktop can register or cancel.

| Sender | Bytes | Reply |
| --- | --- | --- |
| Desktop | 4 | 4 followed by relay Unix seconds (8 bytes) |
| Desktop | 2, invitation ID (16), exclusive expiry (8), SHA-256 of the complete signed envelope (32) | 2 for registered, 0 for a repeated ID or 128 unexpired registrations on this socket |
| Desktop | 3 | Cancel any pending scan and reply 3 |
| Room | 5 followed by invitation ID (16) to desktop, 5 alone to scanner | Pending only. No pairing approval or lesson access |

Malformed controls and overlapping registrations terminate the desktop socket. The local room requires the same parent pass as the current desktop. The Worker supports renewal across parents in MR13. The scan uses the v1 envelope on a separate upgrade. Verify signatures and time before looking up the room. Consume the matching registration synchronously before upgrade. Refuse invalid or unmatched scans with HTTP 403. A competing valid scan cancels the pending socket. A disconnect, expiry, replacement, withdrawal or unexpected scanner message ends pending access. The desktop must discard outstanding invitations on reconnect. The local registry is scoped to a proven socket and cannot protect against a compromised desktop.

Protocol self-review covered time skew, concurrent scans and stale registration. The relay supplies wall time and the desktop separately limits elapsed time. Implementation self-review checked the upgrade order, single-use state and cleanup against the signed scan and replay tests. The synthetic scanner receives the envelope in process. MR06 extends that flow with interruption notices and encrypted pairing. Independent review remains necessary before rollout.

### Local pairing (MR06)

After notice 5, send binary opcode 6, the 16-byte invitation ID and one opaque packet. The room accepts five packets in order from phone, desktop, phone, phone and desktop. The first three carry the existing lab Noise handshake (1–256 bytes each, empty application payloads). The last two carry sealed key confirmation (144 bytes) and a sealed grant (388 bytes). Limit the whole frame to 405 bytes. Drop stale IDs. Cancel on wrong direction, malformed data, expiry, competing scans or disconnect. Notify the desktop of interrupted scans with opcode 7 and the invitation ID. Explicit cancellation retains the opcode 3 acknowledgement. Once the final packet is handed to the phone socket, retire the registration.

The simulated scan transfers the channel public key, invitation envelope and fresh 32-byte secret in process. Check the channel digest before connecting. The shared Rust endpoint binds origin, room, role direction and invitation ID through the existing pairing handshake. Capture its final handshake hash on both endpoints. The phone sends its static channel public key, Ed25519 public key and signature over ASCII `menterelay/v1/pair`, zero, the handshake hash and both keys in order. The desktop checks the static against the actual handshake peer and verifies the signature before prompting.

Protocol self-review. The local desktop must confirm the displayed synthetic learner within 30 seconds and before invitation expiry. Match the current learner again at approval. Store both verified keys and learner together before signing a role 3 grant. Only deliver the grant inside this channel. A refusal, stale prompt or learner switch gives no grant. An interrupted delivery can leave a removable desktop record. The loopback process discards all records on exit. Confirmation is a local decision, never a field on a relay frame. Native UI, durable storage and independent review remain required.


Implementation self-review checked scan binding, message order, cancellation before approval, the local decision deadline and the signed grant round trip. Tests cover a wrong transcript, unexpected peer, changed signature, stale frame, concurrent scans and a learner mismatch. The interactive harness uses a single synthetic learner. Switching learners is a Rust state test. A live session replacement test requires MR08.

### Local return (MR07)

The proven desktop sends byte 8 plus the approved 32-byte phone signing key. Byte 8 alone removes it. The room acknowledges with 8 and refuses a different key with 0 until removal. This adapter supports one allowed phone per desktop and requires the current service pass. Clear registration on desktop disconnect. Removal ends that phone's sessions.

The phone checks its saved grant, opens a fresh socket with the role 3 envelope and answers the [return challenge](#return-and-handoff). Verify the issuer and desktop signatures before room lookup. Require the registered signing key before issuing a challenge. Only after proof may the room offer a pending channel. All controls are binary.

| Direction | Message |
| --- | --- |
| Room to phone and desktop | 9 plus a fresh 16-byte channel ID. Append the proven 32-byte signing key for the desktop only |
| Phone, desktop, phone via room | 10 plus channel ID and one opaque packet. Two resume handshake packets (1–256 bytes each) then a sealed ID and signing key (64 bytes including tag) |
| Desktop to phone via room | 11 plus channel ID and sealed ID (32 bytes including tag) after learner and device confirmation |
| Room to desktop | 12 plus channel ID if the pending channel ends before acceptance |

Protocol self-review. Recheck authorization after asynchronous proof and before promotion. The desktop checks the recorded channel key during Noise IK and verifies the first authenticated phone message against the offered channel, registered key and current learner. The phone verifies the sealed acknowledgement. Refuse stale messages, timeouts and competing candidates without changing an established session. See MR08 for replacement behavior.


Implementation self-review. The adapter bounds outstanding proof attempts to four per desktop and permits one pending return. A live session blocks all contenders. Tests exercise expiry during proof, repeated and invalid replies, the 15-second confirmation deadline, registration removal and a live phone surviving competing returns. The Rust check retains the verified grant in memory and uses a new socket and channel. This is local verification only. Production transport and credential storage still require independent review.

### Local session handoff (MR08)

The MR07 exchange still applies to a first connection and same-key reconnect. A new proven socket may now wait alongside the active one. Byte 15 plus a second 32-byte signing key from the proven desktop adds an approved phone without replacing the first. Reply 15 on success or 0 at capacity. The local limit is two records, one pending channel and one active channel. Byte 8 alone still clears all registrations.

For a different key while a phone is active, substitute offer opcode 13 for 9 on both sockets. Keep the 15-second deadline. Only proceed on explicit phone takeover intent. Append byte 1 to the ID and signing key **inside** the sealed phone confirmation (65 bytes including tag). The desktop compares the offered key with its own current record, verifies the channel and intent and requires a separate local approval for the displayed learner. Send opcode 14 instead of 11 with the sealed acknowledgement. A normal return cannot authorize takeover. On refusal send 12 and the pending ID from the desktop. The room cancels just that candidate and acknowledges with 12 and the ID.

Protocol self-review. Select the required approval when offering the channel and never downgrade a pending takeover. Ignore stale channel IDs. A failed proof, cancelled handshake, missing approval or deadline leaves the old connection untouched. Only after the correct final desktop frame may the room promote the new socket and close the previous one with 4004. Invalidate competing outstanding proofs on promotion. A displaced phone waits for user action. A refusal or late close must never erase device credentials. No hosted listener is enabled.


Implementation self-review. The relay compares socket identity on close, clears old timers and rejects pending IDs from earlier attempts. The desktop checks the sealed request against its active signing key and the current learner. The simulator reserves six seconds each for request and approval within the fifteen-second window. Tests cover dropped candidates, competing proofs, missing intent, stale cancellation, timeout, both refusal paths and successful replacement. The demo keeps credentials in memory and reconnects the original phone after a refused switch. Native persistence, UI and independent review remain outstanding.

### Authenticated lesson (MR09)

After the final desktop acceptance, either endpoint can send binary opcode 16, the current 16-byte channel ID and a Noise transport packet (17–388 bytes, at most 405 bytes total). Use the same transport states and counters as the authenticated return. The room checks the current socket, ID, expiry and registration before forwarding. Drop stale IDs. Never forward data from a candidate. Reject malformed data for the active channel. The existing ticket demo stays on its separate lab protocol.

The desktop checks the active learner and paired phone before each operation. It sends one synthetic question. The phone sends the attempt ID and a one-to-three-digit answer. The desktop saves the answer and receipt together in memory. The test closes the phone socket after grading and before sending any receipt. Keep the desktop and exercise alive. Resume with a new proof, fresh channel and the saved grant. Retry the identical request. The same ID with different content must fail without altering the saved result.

Protocol self-review. Only confirmed sockets can carry lesson packets. The receiver authenticates the payload before acting. A new session cannot use the old ID or transport. The relay sees packet sizes and timing and reports only aggregate counts. A desktop restart loses this synthetic receipt. Durable recovery, larger payloads and real learners remain outside the local check.


Implementation self-review. The authenticated adapter counts requests for the lab subprotocol, scan and return upgrades, and forwarded transport packets. The end-to-end tests require one scan, two returns and zero lab tickets. The usual exchange takes four encrypted packets. A negative check inserts one changed retry before the original retry and verifies that the desktop still grades once. Noninteractive tests allow only the expected aggregate output and empty diagnostics. Interactive questions and feedback use the simulated endpoint console.

### Worker admission (MR10)

Use the same v1 bearer layouts and subprotocol as loopback. At the Worker boundary require GET, a WebSocket upgrade, no browser Origin, no body and exactly the configured HTTPS root URL without a query. The signed audience is the corresponding configured WSS origin. Never infer it from Host or forwarded headers. Reject the lab subprotocol, mixed protocol lists and duplicate or malformed credentials.

Pin the issuer verification key and an explicit withdrawal list in trusted configuration. Reject invalid configuration, expired or withdrawn parents and invalid child envelopes before any room lookup. Return an empty 403 for admission refusal. After verification, look up the room by the digest of the signed desktop public key. Pass only upgrade, subprotocol and the verified bearer to the private room binding for independent verification and proof. No caller-supplied routing metadata crosses this boundary. An unavailable room returns an empty 503.

Protocol self-review. A valid signature permits a room lookup only. Challenges, device authorization and invitation consumption still belong to the room. The isolated admission test binds a counting substitute. The [local room test](#hibernating-room-mr11) exercises real sockets. Deployment stays disabled.

Implementation self-review. The Worker reads a canonical WSS origin, the 32-byte issuer public key in lowercase hex and a list of withdrawn 16-byte parent IDs in lowercase hex. It caches only the public verification key and rereads withdrawals for each request. The runtime test rotates the issuer, changes the withdrawal list, checks role-specific lifetime bounds and verifies that injected routing headers are stripped. Its substitute room returns 204 to signal a successful lookup without accepting a socket. This check does not exercise a deployed edge or room.

### Hibernating room (MR11)

The local Worker uses the same v1 frames and deadlines. The edge routes by signed desktop identity and the room independently verifies the envelope. A pending socket stores only public proof inputs, routing metadata and its deadline until proof is consumed. Discard proof inputs on activation. Live sockets carry the current desktop generation, expiry, public device registrations and channel IDs as applicable. Never attach a bearer, pairing secret, private key, transport packet, learner or receipt. A room wake reconstructs routing from accepted sockets. A desktop disconnect invalidates its generation.

Use one alarm for the earliest outstanding deadline. Recheck deadlines on incoming traffic even if the alarm runs late. Pending proof gets ten seconds and a proven return gets fifteen seconds for desktop confirmation. Fail closed on invalid frames or an expired service pass. Socket attachments are bounded. The local adapter limits unexpired invitation IDs per desktop and retains only one pending scan and one pending return.

Protocol self-review covered replay after wake, stale socket closes, unconfirmed transport and timeout without traffic. A wake preserves live sockets. A process restart requires reconnect. The local test maps loopback HTTP to a fixed synthetic HTTPS origin only in its test entry point. The normal Worker still requires its configured secure origin.


Implementation self-review. The room caps pending proofs at four and retains up to sixteen unexpired invitation IDs per desktop. Fresh room instances discard obsolete desktop generations and unregistered phone sessions before routing. An alarm expires silent proofs even with no incoming messages. The test suite exercises a real local alarm, explicit room reconstruction from attached state, both handoff decisions and the authenticated lesson with correct, incorrect and changed retries. This does not establish hosted eviction timing or persistence across a runtime restart.

### Worker traffic limits (MR12)

These are initial local settings for the Durable Object. Count incoming binary WebSocket messages including the 17-byte routing header. Each UTC minute starts a fresh fixed window. A boundary can admit two windows back to back. Limits are inclusive.

| Scope | Limit per minute |
| --- | --- |
| Room | 24 verified upgrade attempts, 2,048 messages and 4 MiB |
| Socket | 1,024 messages and 2 MiB |
| Bulk subset per room | 1,536 messages and 3 MiB |
| Bulk subset per socket | 768 messages and 1.5 MiB |

Allow eight live sockets, including at most four unproven challenges, one pairing scan and one pending return. Reject excess upgrades with 429. Charge proofs and controls to the socket that sent them. Exceeding a message or byte allowance closes the sender with 4008. Keep room charges separate from desktop identity replacement. Persist admissions and reserve message and byte capacity in blocks. Unspent reservations are forfeited on eviction, never refunded by reconnect. Socket charges follow the socket through proof and hibernation.

**Active channel flow control.** Existing opcode 16 stays limited to 405 bytes total. Worker-only opcode 17 carries an opaque bulk chunk up to 16,384 bytes total with the same ID and transport encryption. Opcode 18 carries the ID and a four-byte unsigned big-endian cumulative acknowledgement for the opposite direction. Count both data opcodes in transmission order from one per direction and channel. Acknowledge only after consuming the ordered packets. Duplicate acknowledgements do nothing. Acknowledgements beyond the last packet are invalid. They confer no authorization or application receipt.

Allow four bulk and eight small packets outstanding in each direction, at most 68,776 application frame bytes per direction. Senders must pause the corresponding class until credit returns. The relay keeps no payload queue. Close the active phone with 4009 on credit overflow. A sender should check for foreground work before sealing each new chunk. Never reorder sealed packets. Control messages and acknowledgements are bounded by the ordinary rate limits. Existing short lessons fit the small window without new acknowledgements.

Protocol self-review. A stalled transfer cannot spend the small packet slots or the reserved portion of a minute's capacity. There is no preemption of bytes already on the wire. Credit tracks compliant receiver consumption, not total network or runtime buffer memory. Quotas are local engineering defaults, not hosted capacity or cost guarantees.


Implementation self-review. The Worker persists one counter record per room. It charges each upgrade and reserves message capacity in blocks of 32 and byte capacity in blocks of 65,536, capped at the remaining allowance. Socket counters and channel credits live in attachments. Promotion preserves the sender’s counters. A new minute resets rate allowances without acknowledging outstanding packets. A socket can have at most 65,536 bytes of bulk and 3,240 bytes of small data awaiting acknowledgement per direction. The Node reference adapter keeps its original short-message protocol.

The local transfer check measures time from the first chunk through the final cumulative acknowledgement, and separately from answer submission through desktop grading. It verifies the figure and grade, then checks the no-ack cutoff. Repeated connections and a second room exercise isolation in the local runtime. Production tuning, including the effect of cold wake and minute boundaries, requires hosted measurements.

### Worker revocation and rotation (MR13)

Worker v1 adds three binary controls from the proven desktop. Older adapters close on unsupported controls. Do not enable these controls on the Node reference adapter. Apply desktop trust changes locally first. A refusal or disconnect never authorizes deletion of endpoint keys.

- Send 19 plus a 32-byte phone signing key to deny that key for this room. Cancel matching proofs, pending handoffs and active channels with 4003. Remove authorization even across desktop replacement. Registration of a denied key returns byte 0. Pair again with a new key.
- Send 20 alone to permanently retire the desktop room. Deny every later upgrade with 403, including a newly issued pass for that desktop identity. Start over with a fresh desktop identity and fresh pairing.
- Send 21 plus a 16-byte parent ID for emergency withdrawal within this room. Drop that pass and all descendants with 4003. Withdrawing the connected desktop also ends its dependent channels. Keep the issuer withdrawal list updated for rejection before routing.

Persist denials before acknowledging with the single opcode byte. For retirement or self-withdrawal send the acknowledgement before closing the desktop. Repeated denials are idempotent. Store at most 64 distinct phone key digests and 64 parent IDs per room. At capacity return 0 for a new entry and retire the room to reset trust. Malformed desktop controls close the sender. A phone cannot issue controls.

Renew by proving a replacement desktop socket and re-registering approved phones. Accept unexpired signed children of either valid parent for the same desktop identity. Invitations still require the live registration fingerprint. Preserve the actual parent on every attachment. Replace the trusted issuer pin to retire the old issuer in one cutover. Roll new passes out before cutover and reconnect afterward.

Protocol self-review. Serialize admission, withdrawal and forwarding. Load durable denials on wake before using attachments. Acknowledged denials take effect before the next event and cannot recall bytes already sent. Check the configured issuer and withdrawal list on each admission and room event. Configuration propagation and wake of idle rooms require operational controls in MR14. No public administrative endpoint is added. This step exercises relay enforcement locally. Automatic grant refresh, secure storage and hosted propagation remain unverified.

Implementation self-review. A local run observed active and pending closure in 1 ms and the desktop acknowledgement in 2 ms. The proof socket reported closure after 10,009 ms, near its original deadline. A delayed valid signature produced no offer. A separate room test verifies the proof attachment is cleared during removal and a fresh room rejects re-registration. The cause of the runtime close delay remains open. These observations do not bound transport close latency. Configuration changes take effect on the next event with the new bindings. Test forced wake and shutdown separately before hosting.

### Worker operational controls (MR14)

Trusted Worker and room bindings require RELAY_MODE and SESSION_EPOCH. The epoch is a positive safe integer. No v1 client frame changes. Ignore caller-supplied policy headers. Missing or invalid controls act as stop. An old attachment without an epoch cannot resume.

- **open** admits signed upgrades. A changed epoch invalidates existing sockets even if the room slept through a stop.
- **drain** returns empty, non-cacheable HTTP 503 before room lookup. Keep proven desktops and active channels in the current epoch. Cancel proofs, scans, pending returns and open invitations on the next room event. Refuse new invitation registration with byte 0. Keep desktop revocation available.
- **stop** rejects upgrades as above. Close all sockets with code 4010 before routing another message. Increment the epoch when stopping and keep that increment when reopening. Use 4010 for cancelled candidates and stale epochs too. Never erase credentials on this signal.

A trusted caller can trigger a policy check on an individual room through its private binding with POST https://room.invalid/wake and no body. The room applies its own configuration and returns an empty 204. This request supplies no policy or identity. The public Worker never forwards this route. A wake is idempotent. No room directory or periodic polling is required.

Protocol self-review. A queued event must observe the current room policy before promotion or forwarding. A room that missed a stop rejects its old sockets by epoch on the next event. A sleeping room without a targeted wake may stay connected until traffic or an alarm. Reopening after drain preserves established sessions. These controls cannot retract delivered packets or guarantee propagation time across hosts.

### Local simulator transport (MR16 preparation)

The development command wraps the ephemeral loopback Worker in a loopback-only TLS listener on port 8787. Only the simulator harness accepts GET /ready with no query or body. It returns an empty 204 with X-MenteRelay: v1 and Cache-Control: no-store. Both simulators use 127.0.0.1. The Android emulator requires an adb reverse mapping on port 8787. Both use a fresh per-run public certificate provisioned out of band. Do not change system trust or allow cleartext in mobile builds.

The check confirms reachability of the local Worker only. It conveys no pass, learner information, pairing state or authorization. WebSocket upgrades retain all v1 checks and the synthetic local audience. A missing or stale certificate, wrong response or timeout means unavailable. Only a new successful check may show availability. No new route exists on the deployed Worker entry point.

Protocol self-review. Keep the private TLS key in memory, regenerate on restart and trust the certificate only for the debug check. Check failure must leave the sample reader usable. Previously issued synthetic credentials cannot survive a restart. No production credentials or lesson data belong on this listener.

### Native simulator class preview (MR16)

Opt in locally by naming a simulator in the desktop development command. This authorizes one scan and defaults to a synthetic learner. Owner-authorized local reads use the separate gateway export below. The desktop passes the v1 invitation envelope (372 bytes), desktop channel public key (32 bytes) and invitation secret (32 bytes) through an app-private, single-use pipe in place of a QR scan. No bearer in arguments, files or diagnostics. Keep the TLS certificate provisioned separately. Do not ship this transport in release apps.

Use the existing signed scan, empty Noise handshake, encrypted phone confirmation and sealed grant. Close the pairing socket. Return with a fresh proof, Noise IK handshake and channel ID confirmation. Only after desktop acceptance may the phone request the snapshot below. The earlier single-frame classes-v1 request is retired. Discard all device and session material at the end. This preview exercises pairing and immediate return, without persistent trust or submissions.

Self-review. Each target gets an independent desktop identity and room. A failed scan or resume requires a fresh desktop command. A delayed or failed preview must leave the sample UI usable. Production pairing requires separate learner approval and native key storage.

### Simulator lesson snapshot (MR18 / MR20)

Opt-in debug endpoints only. After authenticated return, the phone sends
`library-v1` in an encrypted type 16 frame. The desktop replies on 16 with
an encrypted four-byte unsigned big-endian length (1 through 1048576).
It sends exactly that many UTF-8 JSON bytes on encrypted type 17 frames,
16351 plaintext bytes each except the final remainder. After each frame the
phone returns the cumulative packet count on 18, starting at 2 (the length
counts). The desktop sends an encrypted 16 terminator `done` after the last
credit. Reject bad sizes, channel IDs, credits, missing terminators, timeout
or authentication failure. Never display partial data. A snapshot is either
one legacy lesson object or a version 1 library of course and lesson rows.
Both simulator clients must be rebuilt together. No new Worker messages or
production admission paths. Existing non-native clients are unchanged.

For a local read the launcher requests a random, per-launch learner and workspace binding from the desktop gateway over a private pipe. This value stays off the relay network. The gateway checks it in a read-only transaction and again before returning the export. A separate watcher ends the entire local run if the selection changes. This mechanism is for debugging on a single owner's machine. It does not replace desktop confirmation or durable device identity.

### MR17 local simulator trust

Only an explicit `--remember` launch approves a new installation. The existing private simulator pipe stands in for the first QR scan. The mobile endpoint keeps a signing seed in platform-protected storage with a separate installation marker. It still generates fresh Noise keys, invitations, grants and proofs for each transfer. The desktop records the verified signing public key, target and workspace binding in the macOS login Keychain. Records are confined to a single local development set and excluded from study backups.

On `--resume` the desktop requires the same binding and signing key before issuing a new grant. A relaunched app can ask the local launcher to deliver a fresh scan by negotiating ALPN `mr17-ios` or `mr17-android` on the pinned TLS listener. This handshake carries no credentials or content and grants no access. Only a configured target that authenticated at startup can receive a reconnect pipe. The encrypted request in this mode is `library-saved-v1` so an older disposable client cannot be accidentally enrolled. The desktop compares the verified phone signer before issuing a grant and stores the public key only after completing the transfer. The listener coalesces duplicate requests. No new Worker opcode. Existing disposable previews remain the default.

Lost storage, a changed installation or a mismatched key requires explicit approval again. Revocation invalidates the local session and clears private screens on their next listener check. Stop and restart with the remaining approvals. This is simulator-only trust on a controlled Mac. A physical-device rollout still needs a QR flow, backup and restore testing and independent security review.

### MR17 wired debug transport

A one-shot iPhone launch selects an exact wired usbmux device. The Mac supplies an ephemeral public TLS pin through Xcode. The app places a fresh 32-byte signing public key in its private cache under a launch-specific name for Xcode to retrieve. The signing seed stays in memory. Only a paired development Mac and trusted debug builds are in scope.

The Mac delivers the existing 436-byte invitation over the USB stream to phone loopback port 28787, then forwards pinned TLS to a separate ephemeral Mac loopback listener. The phone makes the same two v1 connections and signs the existing confirmation. The desktop checks the retrieved signer before granting access. The reader requests library-saved-v1 with this ephemeral identity. No Worker wire changes or persistent approval. After rendering the library the phone probes the pinned listener every two seconds using mr17-ios. In the development build an inactive scene hides the reader, disables interaction and invalidates in-flight probes. Its in-memory view can resume only after a new foreground probe to the same pinned launcher within 60 seconds of the previous successful check. The launcher expires after 60 seconds without probes. A failed check or expiry discards the reader when the app runs. A suspended app can retain hidden memory until it runs again. A new session requires an explicit launch.
