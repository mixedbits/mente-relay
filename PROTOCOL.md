# Local lab protocol

This experimental format is scoped to one run. Production peers must reject the lab protocol.

1. The launcher generates two pairs of independent 32-byte random tickets. It passes their lowercase hex values and an ephemeral port to the simulator through stdin. One pair is reserved for reconnect. The endpoint process generates both device identities, a random room, an invitation and a shared secret locally. This simulates an out-of-band exchange.
2. Each client opens a WebSocket on the loopback root path with subprotocol `menterelay.lab.v1` and an Authorization bearer ticket. The adapter rejects unknown or used tickets, browser origins, other paths and wrong subprotocols. Each ticket selects one side of one pair. No pairing secret is sent to the relay.
3. The phone initiates Noise XKpsk3 for pairing and IK for resume using snow with 25519, ChaChaPoly and SHA256. The prologue concatenates ASCII `menterelay/lab-v1/phone-to-desktop`, a zero byte, the two-byte big-endian origin length, origin bytes (ws://127.0.0.1 and the port separated by a colon), 32 room bytes, and mode 1 plus 16 invitation bytes for pairing or mode 2 alone for resume. Handshake payloads are empty. Both endpoints check the expected peer key. On any mismatch discard the session.
4. Each binary WebSocket message contains one Noise packet. Maximum 65,531 bytes, reserving five bytes for future routing. Transport plaintext can occupy up to 65,515 bytes. Text and empty messages close the socket. The adapter drops the connection if the peer is absent or its send backlog exceeds 256 KiB. No offline queue.
5. A protected phone resume request precedes any lesson. The desktop sends the synthetic exercise. The phone sends a fixed attempt ID and answer. The desktop retains one result in memory. Repeating the ID and answer returns that receipt. Changing the answer under that ID fails. A process restart loses the fixture.

## Before any external pilot

Specify and test signed admission, invitation consumption, device confirmation, channel binding, credential renewal, withdrawal, connection budgets and shutdown. Exercise mobile secure storage, desktop learner isolation and durable submission recovery. Review the protocol and implementation separately. Never expose the lab ticket endpoint as a production service.
