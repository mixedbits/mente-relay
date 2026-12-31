# MenteRelay delivery plan

**First release** · An invited learner pairs a phone, opens a class over cellular, asks a tutor and submits an answer. The desktop saves one grade and the phone can recover the receipt after a disconnect.

**Next ticket** · [MR15](#mr15) — repeatable measurements. Run `npm run lesson:worker` to try the authenticated local flow. **MR27** is the invite-only release decision.

[Architecture](README.md#planned-architecture) · [Protocol](PROTOCOL.md) · [Secrets](SECRETS.md) · [Contribution checks](AGENTS.md)

## Resume here

1. Read the next ticket, check [open PRs](https://github.com/mixedbits/mente-relay/pulls) for its ID and verify its dependencies. Start from current main. Use the ticket ID in the branch and PR title.
2. Use Node 24 and stable Rust. Run `npm ci` and `npm test`. The quick checks below are safe on loopback with synthetic data.
3. Work one ticket at a time. Run its acceptance check and the repository checks. For work in another client, link its integration evidence here without copying private records.
4. Update this file in the same PR. Mark a row **Done** only with a passing check and a commit or PR link. Move the next-ticket pointer. Keep IDs stable. Label anything waiting on a decision **Blocked** and state what would unblock it.
5. If interrupted, leave a handoff in the PR with the ticket, branch and commit, last passing command, failing case, and exact next step. Keep secrets and real learner data out of handoffs.

| Done locally | Evidence | Boundary |
| --- | --- | --- |
| MR01 · Encrypted lesson and receipt retry | [Initial implementation](https://github.com/mixedbits/mente-relay/commit/45a9746) · `npm run demo -- --drop-receipt` prints `Desktop grading runs: 1` | Simulated devices, disposable tickets and an in-memory result |
| MR02 · Signed desktop admission | [PR #2](https://github.com/mixedbits/mente-relay/pull/2) · `npm run admission` prints `Desktop admitted` | Loopback issuer and verifier. No phone or lesson on this socket yet |
| MR03 · Shared desktop admission examples | [Implementation](https://github.com/mixedbits/mente-relay/commit/be0e89c768578fbc2629a3e556450391deaef5fe) · `npm test` checks the [same bytes](fixtures/desktop-v1.txt) in Rust and TypeScript | Covers the desktop pass and proof only |
| MR04 · Phone admission contract | [Implementation](https://github.com/mixedbits/mente-relay/commit/7202a734d43127af06f1798f7310a3a086878eeb) · `npm test` checks [shared cases](fixtures/phone-cases.txt) in both languages | [Contract and review](PROTOCOL.md#phone-admission-v1) only. No live phone admission |
| MR05 · Signed one-use invitations | [Implementation](https://github.com/mixedbits/mente-relay/commit/a5e068c317854e47c2f4648463a5746627911749) · `npm run admission` claims, cancels and rejects replay. `npm test` covers competing scans and expiry | Loopback pending scans only. Live phone preservation covered in MR08 |
| MR06 · Local pairing and approval | [Implementation](https://github.com/mixedbits/mente-relay/commit/6020109ad56af3ce28009fa35d3523ea337bf478) · `npm run pair` prompts for approval. `npm test` covers approval, refusal, timeout and learner mismatch | Simulated scan, one synthetic learner, in-memory record. No native UI or persistent grant |
| MR07 · Returning phone admission | [Implementation](https://github.com/mixedbits/mente-relay/commit/7a5a0780300073555718505beef06061c8c61c5f) · `npm run return` pairs once and reconnects. `npm test` checks replay, timeouts, removal and competing attempts | In-memory grant and one phone. A live session refuses contenders. Lesson delivery remains separate |
| MR08 · Reconnect and handoff | [Implementation](https://github.com/mixedbits/mente-relay/commit/b42475caadf64efb5017003ac9a4b9126d2ec108) · `npm run handoff` exercises two phones. `npm test` checks interruption, refusal, timeout, late events and replacement | Two simulated phones and one learner. Keys stay in memory for the run |
| MR09 · Authenticated lesson | [Implementation](https://github.com/mixedbits/mente-relay/commit/e066c5dfce3d5b7b85bb54c365dec2529d9c8aa9) · `npm run lesson` pairs, grades once and recovers the receipt. `npm test` checks changed retries and aggregate output | Loopback, synthetic devices and one in-memory receipt. No hosted relay |
| MR10 · Worker admission | [Implementation](https://github.com/mixedbits/mente-relay/commit/c7586ee954f623add828437f01278b47afec599f) · `npm run test:worker` checks all three roles and zero lookups on admission refusal | Local workerd and counting room substitute |
| MR11 · Hibernating room | [Implementation](https://github.com/mixedbits/mente-relay/commit/1ff714a2c954fc0cdb30c44d8aacbecbdd89c8ac) · `npm run lesson:worker` recovers the original grade. `npm run test:room` checks alarms, restored socket state and handoff | Local workerd. Reconstruction tested separately from hosted eviction. No deployment |
| MR12 · Worker traffic budgets | [Implementation](https://github.com/mixedbits/mente-relay/commit/fb9ab4d4203ece8947876105ce9d0e38717cd2b2) · `npm run test:traffic` transfers an encrypted figure while grading an answer, then checks stalled delivery. `npm test` covers reconnects, wake and room isolation | Provisional local limits. Measurements exclude hosted latency and billing |
| MR13 · Revocation and rotation | [Implementation](https://github.com/mixedbits/mente-relay/commit/388f85cc4199bd7b9dce21594bbde49e91235da5) · `node --test relay/tests/revocation.test.ts` covers overlap, removal, withdrawal and retirement. `npm test` checks wake and issuer cutover | Local Worker only. [Timing observations](PROTOCOL.md#worker-revocation-and-rotation-mr13) include a delayed proof close |
| MR14 · Operational controls | [Implementation](https://github.com/mixedbits/mente-relay/commit/971033de82c783e228a434c574f660457e23a950) · `npm test` exercises admission pause, stop, wake, reopen and fixed counters. [Recovery procedure](OPERATIONS.md) | Local simulation. Proof close issued within milliseconds, client observed about ten seconds later. Hosted propagation and provider logging remain unverified |

## A. One authenticated local lesson

**Complete locally.** Follow the [lesson instructions](README.md#try-it). The desktop must stay running during the simulated phone disconnect. The original ticket demo remains a separate regression check.

## B. Relay ready for a hosted test

Build and test locally until MR23. Keep the admission logic portable. Never deploy the Node test issuer or disposable ticket adapter.

### MR15

**Ready · Repeatable measurements.** Requires MR09. Place the trace runner in [tools/local](tools/local/) and its regression checks in [relay/tests](relay/tests/). Start with the authenticated lesson and traffic checks. Keep both hosting candidates on the same synthetic workload and avoid any deployment.

- [ ] Define a repeatable trace of idle sockets, bursts, reconnects and interrupted streams.
- [ ] Replay the same trace against both candidates. Record runtime versions, sample counts and workload settings.
- [ ] Report latency percentiles, frames, bytes, duplicate submissions and duplicate grading outcomes. Keep diagnostics aggregate-only.
- [ ] Document how to reproduce the comparison and distinguish local results from hosted cost and performance.

## C. Desktop and mobile integration

These tickets need client work. Keep shared wire definitions and interoperability tests here. The desktop owns authorization and learning state.

| ID | Depends on | Work and acceptance check |
| --- | --- | --- |
| MR16 | MR04 | **Shared Rust bindings.** [Simulator transport](README.md#run-the-local-simulator-relay) is available for development. Verified disposable pairing, fresh-socket resume and a synthetic class on both ARM64 simulators. Tests reject mismatched invitations and file-based pairing. Run pairing and resume from the desktop shell, Swift and Kotlin on physical targets. Verify mismatched context fails. Keep private key material inside the native boundary. |
| MR17 | MR16 | **Device storage and recovery.** [Local simulator approval](README.md#remember-local-simulators) uses iOS Keychain, Android Keystore and macOS Keychain. Verified cold app and launcher restarts, missing iOS marker, explicit revocation, signer mismatch and encrypted snapshot recovery. Verified one-shot [wired iPhone preview](README.md#wired-iphone-preview-mr17) through reader mount and heartbeat. Development-only foreground revalidation has automated coverage. Confirm a short app switch and expiry on hardware. Still open for persistent physical device pairing, QR approval in the desktop shell, actual backup and restore, reinstall and lost-device recovery. |
| MR18 | MR09 | **Desktop mobile API.** The [read-only simulator export](README.md#full-local-lessons) sends complete lesson text in bounded encrypted chunks. The local watcher clears previews on a detected switch. Tested malformed records, workspace and learner switches, size limits and stalled startup. Still open for the desktop shell and production devices. Limit requests to listing classes, fetching a lesson, asking, submitting and resuming. Test every operation with another learner’s IDs. A learner switch stops streams and clears private views. |
| MR19 | MR18 | **Durable outcomes.** Persist operation IDs and revision checks for answers and tutor asks. Race desktop and phone submissions, restart after commit and drop replies. Recover one result. Surface unknown provider outcomes without automatic paid retries. |
| MR20 | MR17, MR18 | **First native lesson.** The local debug reader on iOS and Android reuses desktop LessonView, KaTeX and FigureFactory with packaged assets. Offline Chromium and WebKit checks cover math, tables, figures, script text and navigation. Persistent pairing still requires MR17. Select the first platform by available test devices. Pair through the desktop shell, open the saved step, browse classes and render math and FigureFactory content offline within the view. Check accessible fallbacks. |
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
