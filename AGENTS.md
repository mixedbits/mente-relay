# Working on MenteRelay

Read [SECRETS.md](SECRETS.md), [README.md](README.md) and [the lab protocol](PROTOCOL.md) first. This is the public MenteRelay product repository. Keep the planned architecture and local test instructions current. Keep simulator behavior clearly separated from production guarantees.

## Boundaries

- Rust owns endpoint channel state. Keep pairing and resume behavior in `channel/src/lib.rs` so the desktop and both mobile platforms can eventually share it. Use maintained libraries. Never implement cryptographic primitives here.
- The TypeScript relay routes opaque binary messages. It must never parse lesson content, call models, grade work or hold endpoint secrets. Keep Node-specific local harness code separate from the Worker adapter in `relay/src/`.
- The desktop owns learner authorization, progress, grading and receipts. The exercise in `tools/desktop/src/main.rs` is synthetic. Never connect this harness to real study data.
- Keep the lab bound to loopback on an ephemeral port. Local tickets are disposable fixtures. Never enable them in a public listener. Hosting, spending and releases require explicit owner approval.

## Change workflow

Start with [PLAN.md](PLAN.md). Use the ticket ID in your branch and PR, update the roadmap with verification evidence in the same change, and leave a handoff if interrupted.

1. Check Git status and worktrees. Start a focused branch from updated main. Use an isolated worktree if another session has changes. Never discard unrelated edits.
2. Keep changes small. Use Rust 2024, strict TypeScript and Node 24. Keep both lockfiles current. Explain new runtime dependencies. Format Rust with rustfmt. For architecture changes update docs/architecture.figurescript and regenerate docs/architecture.svg with FigureFactory.
3. Document wire changes in PROTOCOL.md with message direction, version, limits, failure behavior and compatibility. Include positive and negative tests. Exercise disconnects, stale state and duplicate operations when changing recovery. Preserve empty handshake payloads.
4. Run `npm ci`, `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings` and `npm test`. Also run `npm run demo` after changing a user-visible flow. Report any skipped checks.
5. Review protocol changes separately from implementation changes. Request review before merging. Keep production transport disabled until admission, key storage, revocation and recovery have been reviewed and tested on the intended platforms. Describe the limits of the review.
6. Use a focused pull request against main. Describe behavior, tests and unresolved risks. Do not publish releases, deploy or change repository visibility as part of a code change.

## Public repository hygiene

Use synthetic examples. Never commit private planning documents, credentials, signing material, pairing codes, real transcripts, identifiers or machine-specific paths. Keep payloads, authorization headers, device keys and pairing secrets out of logs and error output. Report aggregate counts only at the relay. Run `npm run check:secrets` after staging. Inspect the staged diff and generated files before pushing.
