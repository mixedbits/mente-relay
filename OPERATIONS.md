# Relay operating procedure

This procedure covers the [local Worker controls](PROTOCOL.md#worker-operational-controls-mr14). No hosted control plane is configured. Use synthetic credentials and loopback only. Changes to production configuration require separate approval and review.

## Choose the smallest intervention

| Situation | Action | Expected result |
| --- | --- | --- |
| One lost phone or compromised pass | Use [desktop removal or withdrawal](PROTOCOL.md#worker-revocation-and-rotation-mr13). Update the issuer withdrawal list for a compromised pass. | Other approved devices can still connect. |
| Maintenance or admission overload | Set RELAY_MODE to drain on the edge and rooms. Keep SESSION_EPOCH unchanged. | Upgrades return 503. Active lessons continue. Unconfirmed sessions end on the next event. |
| Incident affecting established channels | Set RELAY_MODE to stop and increase SESSION_EPOCH on both sides. | Upgrades return 503. Rooms clear attachments and request closure with 4010 before forwarding on their next event. |
| Compromised desktop | Retire that room, withdraw every affected parent and replace the desktop identity. | Returning to open cannot restore this room. Pair phones again. |

Supply a positive safe integer for SESSION_EPOCH. Start at 1 locally. Never recycle an epoch or decrement it on rollback. The edge sets the internal epoch header itself. Mixed epochs reject upgrades. A missing or invalid mode or epoch stops service.

## Wake and verify

For a known affected room, a trusted operator with the private binding can call its fetch method with an empty POST to `https://room.invalid/wake`. The call applies existing room configuration. It accepts no policy input. A 204 confirms processing only. Do not use a public URL or log room identifiers. For a global incident keep stop in place while validating propagation. An untouched sleeping room checks the new epoch on its next event even if service has already reopened. There is no global wake broadcast or maximum time to disconnect idle sockets.

Run `npm run test:worker` and `node --test relay/tests/operations.test.ts relay/tests/worker-room.test.ts relay/tests/revocation.test.ts`. Verify admission refusal before room lookup, drain with a live lesson, repeated private wakes, stale events after reopening, and withdrawal of a pending proof. Compare the room close counter with the client close event. In a local run the counter was observed after 3 ms and the client reported closure after 10,008 ms. The cause of that delivery delay remains open. Neither timing predicts hosted performance.

The local harness accepts only fixed counter lines for accepted, refused, unavailable, scans, returns, packets, proofStops and labTickets. Unexpected output fails the run without echoing it. The normal Worker entry point excludes the diagnostic adapter. Before hosting, independently verify provider logging, traces, error capture and configuration propagation. Keep identifiers, request metadata and application content out of metrics and incident notes.

## Recover or roll back

1. Keep admission closed during incident recovery. Preserve the newest issuer pin, withdrawals, per-room denials, traffic counters and epoch. Do not restore old room storage. Roll back code only to a version that enforces these controls and understands current storage. Otherwise remain stopped and fix forward.
2. Recheck affected and unrelated synthetic rooms. An old attachment, withdrawn parent or retired identity must fail. Confirm the current issuer works. Restore open on rooms first and the edge last, keeping the incremented epoch after stop. For routine drain retain the original epoch.
3. Reconnect using a fresh challenge. Never replay a proof or delete local keys on refusal. For temporary 503, 4010 or transport loss, clients should wait a randomized 1–2, 2–4, 4–8, 8–16 and 16–32 seconds before five retries, then wait for user action. For 429 wait at least a minute and count it against that budget. Do not automatically retry a 403 or displaced session. Retain the original submission ID for receipt recovery. These retry limits are guidance for client integration.
4. If a denied session returns, stop again with a new epoch. Escalate privately following [the secrets policy](SECRETS.md). Keep production disabled until independent review and pilot approval.
