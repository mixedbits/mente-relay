# MenteRelay delivery plan

**First release** · An invited learner pairs a phone, opens a class over cellular, asks a tutor and submits an answer. The desktop saves one grade and the phone can recover the receipt after a disconnect.

**Next ticket** · [MR04](#mr04) — define phone invitations and returning-phone admission. The signed desktop check and encrypted lesson demo currently run separately. **MR09** is the first combined local test. **MR27** is the invite-only release decision.

[Architecture](README.md#planned-architecture) · [Protocol](PROTOCOL.md) · [Secrets](SECRETS.md) · [Contribution checks](AGENTS.md)

## Resume here

1. Read the next ticket, check [open PRs](https://github.com/mixedbits/mente-relay/pulls) for its ID and verify its dependencies. Start from current main. Use the ticket ID in the branch and PR title.
2. Use Node 24 and stable Rust. Run `npm ci` and `npm test`. The two quick checks below are safe on loopback with synthetic data.
3. Work one ticket at a time. Run its acceptance check and the repository checks. For work in another client, link its integration evidence here without copying private records.
4. Update this file in the same PR. Mark a row **Done** only with a passing check and a commit or PR link. Move the next-ticket pointer. Keep IDs stable. Label anything waiting on a decision **Blocked** and state what would unblock it.
5. If interrupted, leave a handoff in the PR with the ticket, branch and commit, last passing command, failing case, and exact next step. Keep secrets and real learner data out of handoffs.

| Done locally | Evidence | Boundary |
| --- | --- | --- |
| MR01 · Encrypted lesson and receipt retry | [Initial implementation](https://github.com/mixedbits/mente-relay/commit/45a9746) · `npm run demo -- --drop-receipt` prints `Desktop grading runs: 1` | Simulated devices, disposable tickets and an in-memory result |
| MR02 · Signed desktop admission | [PR #2](https://github.com/mixedbits/mente-relay/pull/2) · `npm run admission` prints `Desktop admitted` | Loopback issuer and verifier. No phone or lesson on this socket yet |
| MR03 · Shared desktop admission examples | [Implementation](https://github.com/mixedbits/mente-relay/commit/be0e89c768578fbc2629a3e556450391deaef5fe) · `npm test` checks the [same bytes](fixtures/desktop-v1.txt) in Rust and TypeScript | Covers the desktop pass and proof only |

## A. One authenticated local lesson

### MR04

**Ready · Specify phone admission.** Requires MR03. Start in [PROTOCOL.md](PROTOCOL.md#desktop-admission-v1) and use [the desktop example](fixtures/desktop-v1.txt) as the format reference. Keep this ticket focused on the contract before enabling any new connection path.

- [ ] Define the invitation and returning-phone pass fields, signer, audience, lifetime, role and binding to the paired device. Specify renewal across desktop service-pass rotation.
- [ ] Trace first pairing, reconnect, takeover and withdrawal. State which checks happen before room access, which require the desktop, and what the phone displays on refusal.
- [ ] Add shared synthetic examples for valid layouts and wrong role, room, time and device. Require both implementations to agree on the expected fields and rejection cases.
- [ ] Record a protocol review separately from implementation review. Resolve blocking findings before MR05.

| ID | Depends on | Work and acceptance check |
| --- | --- | --- |
| MR05 | MR04 | **Issue one-use invitations.** Extend the Rust desktop and TypeScript verifier. An admitted desktop opens a short-lived invitation. Test expiry with a skewed desktop clock, cancellation, reuse, concurrent scans and a different room. A failed attempt requires a fresh invitation. |
| MR06 | MR05 | **Pair and approve.** Exchange the pairing handshake through the room. Require local confirmation and bind both phone keys to one learner. Wrong confirmation, timeout or a learner switch leaves no usable grant. Never send the QR secret to the relay. |
| MR07 | MR06 | **Admit a returning phone.** Verify its grant and fresh proof. Desktop must confirm the encrypted peer before forwarding lesson data. Reject removed, expired and mismatched credentials without evicting the current phone. |
| MR08 | MR07 | **Handle reconnect and takeover.** Reconnect the same phone, replace a different phone only after explicit approval, and ignore late frames from old sockets. A relay rejection must never erase device keys. Test two competing clients. |
| MR09 | MR01, MR08 | **Join admission to the lesson path.** Add a single `npm run lesson` command. Pair, answer, drop the receipt, reconnect and obtain the original grade. Assert one grading run, zero lab tickets and no plaintext lesson data in relay logs. Keep the original demo as a regression check. |

## B. Relay ready for a hosted test

Build and test locally until MR23. Keep the admission logic portable. Never deploy the Node test issuer or disposable ticket adapter.

| ID | Depends on | Work and acceptance check |
| --- | --- | --- |
| MR10 | MR04 | **Worker entry point.** Validate upgrade, origin, audience, role, signatures, expiry and withdrawal before routing. Test rejected handshakes with a room lookup counter of zero. Reject the lab subprotocol. |
| MR11 | MR09, MR10 | **One room per desktop.** Port the proven socket lifecycle to a hibernating Durable Object. Restore live socket metadata after wake, close silent pending sockets and repeat MR09 through the local Worker runtime. |
| MR12 | MR11 | **Bound traffic.** Enforce message, byte, connection and pending-handshake limits. Retain budgets across reconnects and desktop replacement. Test a slow receiver, a large figure and foreground answers competing for bandwidth. |
| MR13 | MR11 | **Revoke and reset.** Revoke one phone, retire a room, replace a service pass and withdraw an old issuer. Verify stale devices cannot resume and unrelated desktops stay online. |
| MR14 | MR12, MR13 | **Operational controls.** Test blocking new admissions and stopping active and sleeping rooms separately. Validate log redaction and aggregate-only metrics. Document recovery, rollback and retry limits. |
| MR15 | MR09 | **Repeatable measurements.** Add a synthetic trace runner for idle sockets, bursts, reconnects and interrupted streams. Report latency percentiles, frames, bytes and duplicate outcomes. Feed the same trace to both hosting candidates. |

## C. Desktop and mobile integration

These tickets need client work. Keep shared wire definitions and interoperability tests here. The desktop owns authorization and learning state.

| ID | Depends on | Work and acceptance check |
| --- | --- | --- |
| MR16 | MR04 | **Shared Rust bindings.** Run pairing and resume from the desktop shell, Swift and Kotlin on physical targets. Verify mismatched context fails. Keep private key material inside the native boundary. |
| MR17 | MR16 | **Device storage and recovery.** Verify platform storage, backup exclusions and installation identity. Simulate reinstall, restore, reset and lost phone. Require fresh confirmation when trust cannot be established. |
| MR18 | MR09 | **Desktop mobile API.** Limit requests to listing classes, fetching a lesson, asking, submitting and resuming. Test every operation with another learner’s IDs. A learner switch stops streams and clears private views. |
| MR19 | MR18 | **Durable outcomes.** Persist operation IDs and revision checks for answers and tutor asks. Race desktop and phone submissions, restart after commit and drop replies. Recover one result. Surface unknown provider outcomes without automatic paid retries. |
| MR20 | MR17, MR18 | **First native lesson.** Select the first platform by available test devices. Pair through the desktop shell, open the saved step, browse classes and render math and FigureFactory content offline within the view. Check accessible fallbacks. |
| MR21 | MR19, MR20 | **Finish a lesson.** Ask about a passage, submit an answer and switch networks during feedback. Confirm one grade, one progress change and one review update on desktop. Check sleep, backgrounding and resumption without duplicate text. |

## D. Invite-only release

| ID | Depends on | Work and acceptance check |
| --- | --- | --- |
| MR22 | MR14, MR17, MR19 | **Review before hosting.** Review protocol and implementation separately. Track findings to regression tests, close high-severity issues and document remaining risks. Confirm no production path accepts test credentials. |
| MR23 | MR15, MR21, MR22 | **Approve a bounded pilot.** Prepare deployment configuration, privacy notice, consent, budget, monitoring and rollback plan. Obtain explicit approval before deploying or spending. |
| MR24 | MR23 | **Measure hosted behavior.** With approved synthetic traffic, compare idle billing and warm/cold latency with the regional baseline. Rehearse revocation, shutdown and recovery. Record actual costs and shutdown times. |
| MR25 | MR24 | **Physical cellular round trip.** Repeat MR21 over cellular with a home desktop behind a router. Verify neither device needs an inbound port. Test a sleeping desktop and recovery on wake. |
| MR26 | MR25 | **Invited learner trial.** With consent, measure successful resumes, interruptions, blocked sessions and completed lessons. Use aggregate client counts for cost per lesson. The relay cannot infer completion from encrypted traffic. |
| MR27 | MR26 | **Release decision.** Publish a readiness summary with supported platforms, known limitations, test results and rollback owner. Obtain explicit release approval before distributing builds. |

### Proposed pilot targets

Measure the same workload in each region and publish sample sizes. These are targets, not results.

- In-region p95 echo under 200 ms warm and 500 ms cold. Saved lesson visible within 1.5 seconds p95 with the desktop awake.
- Ordinary network handoff recovers within 5 seconds p95. No cross-learner delivery, duplicate grades or unintended tutor retries.
- Fewer than 0.01% of idle connected seconds billed active in a 24-hour test. Project below $0.10 per 1,000 lessons at two million monthly lessons using measured usage.

**After the pilot** · Complete the second native client, then evaluate offline reading from measured demand. General enrollment, push notifications, exams and offline submissions remain outside the first release.
