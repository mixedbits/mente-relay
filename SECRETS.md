# MenteRelay secrets policy

Applies to people, agents, build jobs and releases. The local lab requires **zero external secrets**. Never request a real credential to run a demo or a test.

## Where material belongs

| Material | Permitted location |
| --- | --- |
| Lab tickets, invitation secret and test identities | Generate fresh for each run. Keep in memory. Pass tickets over the private child-process pipe. Discard on exit. |
| Device private keys, trusted phone records and passes | The explicit MR17 simulator workflow saves only platform-protected signing keys and approved public device records. Never persist invitations or grants in this workflow. Use the device credential store with platform-specific backup and restore controls. Keep outside study backups. Require fresh approval after an uncertain restore. |
| Service-pass signing key | Under the issuer's control, offline or in a dedicated signing service. Never in a Worker, client, source repository or general CI job. Only the verification key is distributable. |
| Deployment credentials | Prefer short-lived credentials. Otherwise use a narrowly scoped token in a protected deployment environment with approval. Separate development, pilot and production. |
| Future runtime secrets | Use managed secret bindings for the intended environment. Never put secret values in Worker configuration, build arguments or client bundles. |
| AI provider credentials | Desktop only. No relay or phone access. |

## Development and operations

- Never paste credentials into chat, issues, commits, PRs, screenshots, browser URLs, shell history or terminal recordings. Never print the environment or dump request objects. Agents must not inspect credential files to troubleshoot this lab.
- Use synthetic records. Treat QR contents, pairing codes, bearer headers, invitations, session keys and device grants as secrets. Treat IP addresses, stable room and device IDs, drafts, lesson text, photos and answers as private. Do not include them in relay logs, telemetry, exception reports or test artifacts.
- Log aggregate counts and safe error categories only. Keep request logging, traces, payload capture and crash uploads disabled for real traffic until redaction has been verified. The console exercise uses synthetic content only.
- Use a secret manager for local integrations. If a tool requires a local file, restrict its permissions, keep it outside Git and remove it when done. Ignore rules are a backstop. Never force-add an ignored secret. Never commit encrypted credential backups.
- Build and test untrusted contributions without secrets, deployment access or writable repository tokens. Pin external actions to reviewed commits. Never run untrusted code in a privileged workflow. Require a second approval for production rollout and key changes.
- Before committing, stage only intended files, review file names and run `npm run check:secrets`. It reads the Git index and reports paths only. It covers common formats, not every credential. Check generated files and history before publishing. Enable repository secret scanning and push protection where available.

## Suspected exposure

1. Stop the push or rollout. Notify the owner privately with the affected system, time and location. Never forward the value. If the repository is public, assume published credentials have been copied.
2. Revoke or rotate affected credentials promptly at the issuer. Terminate affected sessions, invalidate grants and require renewed pairing when device trust is compromised. For an issuer-key leak, suspend issuance and block trust in the old key before resuming.
3. Check access records and downstream copies including CI artifacts and caches. Remove exposed data from the working tree. Coordinate history cleanup with the owner. Deleting a file cannot revoke a credential.
4. Verify the old credential fails, restore access with minimum permissions and add a synthetic regression test. Record the incident privately without secret values.

References: [GitHub secret remediation](https://docs.github.com/en/code-security/secret-scanning/working-with-secret-scanning-and-push-protection/remediating-a-leaked-secret), [Actions security](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions), [Worker secrets](https://developers.cloudflare.com/workers/configuration/secrets/).
