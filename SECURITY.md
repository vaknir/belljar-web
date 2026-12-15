# Security policy

This project is a local web-research MCP server. It lets an AI agent fetch pages and, optionally, drive a real
browser inside a locked-down container. Its whole purpose is to keep an untrusted web page away from the host,
the user's credentials and the user's money, so security reports are welcome and taken seriously.

## Supported versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes: security fixes |
| < 1.0   | No |

Only the latest stable release receives fixes. Version 1.1.0 is in preparation. Please reproduce a problem on the
latest release (or on `main`) before reporting it.

## Reporting a vulnerability

**Email [security@belljar.dev](mailto:security@belljar.dev) privately.** During the private preview,
please keep vulnerability details out of issues, pull requests and discussions. If you are unsure whether a
bug has security implications, use this address. Omit credentials, cookies and personal data.

A good report has:

- the version or commit, how it is run (stdio MCP, which `BELLJAR_*` settings are set, such as `BELLJAR_SESSIONS` and
  `BELLJAR_LOGIN`; do not include paths or addresses)
  and the host OS and Docker version;
- what you expected to be blocked and what actually happened;
- the smallest reproduction you can give: an HTML fixture or a short script is best. Prefer local fixtures over
  real sites (see Safe harbor below);
- the impact in your words: what an attacker gains and what they must already control.

## What happens next

| Step | Target |
| ---- | ------ |
| Acknowledgement of your report | within 5 working days |
| Triage: confirmed, not reproducible, or out of scope, with the reasoning | within 10 working days |
| Fix or mitigation, by severity | critical and high: 30 days; medium: 60 days; low: 90 days |
| Public advisory | when the fix is released, or at 90 days after the report, whichever is first |

These are targets for a small project maintained by one person, not a contractual promise. If a deadline is going to
slip you will be told why. Disclosure is coordinated: please keep the details private until the advisory is
published, and the maintainer will credit you in it unless you prefer not to be named. If you need to publish earlier
because the issue is being actively exploited, say so in the report.

### CVE identifiers

Confirmed vulnerabilities are published as a GitHub Security Advisory (GHSA) on this repository. From a published
advisory the maintainer can request a CVE ID directly through GitHub, which acts as the CNA for it. Reporters do not
need to request one themselves, and will be told the ID once it is assigned.

## Scope

In scope: anything that lets a web page, a search result, a tool argument or another local process break a guarantee
the documentation makes. A behaviour the documentation already lists as a residual risk or a
[known gap](docs/security-model.md#known-gaps-measured-by-the-offline-evaluation) is not a broken guarantee, including
where it would otherwise fall under a bullet below (see Out of scope).

- **Sandbox escape:** the browser leaving its container, gaining capabilities, host mounts, the Docker socket or a
  network interface it should not have (`--network=none`, no capabilities, read-only root, `no-new-privileges`).
- **SSRF and relay bypass:** reaching a non-public address, a port other than 443 (other than the documented cleartext
  port 80 of the static `fetch(render=false)` path), a URL with credentials, or a mixed public/private DNS answer, through `fetch`, `web_search`, redirects, subresources or the HTTPS CONNECT
  relay (including DNS rebinding between validation and connection, and an address the HTTP client rewrites into
  another one before it dials).
- **Guard bypass in session mode:** completing a payment, purchase, login or other irreversible commit that the
  payment, login-state, sensitive-field or commit-window guards are supposed to stop, or tricking the classifier into
  treating a payment page as harmless.
- **Secrets reaching the model, logs or results:** a credential from `type_secret`, a secret file, a handoff
  session, a cookie or an OTP appearing in tool output, snapshots, logs, error messages or on disk.
- **A forged evidence boundary:** any tool result or tool error holding an opening or closing
  `untrusted_page_evidence` tag other than the genuine pair around the evidence, in any spelling the
  [security model](docs/security-model.md#what-the-code-guarantees) says is covered.
- **Handoff viewer and its listener:** capability-token handling, Origin/Host checks, cookie handling, the
  single-viewer and arming rules, anything that lets a different local or remote party see or drive the live view.
  This includes the experimental, opt-in **phone viewer (Tailscale)** mode (`BELLJAR_TAILSCALE_PHONE`): the address validation
  (only a Tailscale address is ever bound, never a wildcard), the peer policy (only the one configured address; this computer
  is refused) and the Tailscale CLI calls, and any way a device that the policy refuses gets a different answer than the
  unknown-token 404.
- **Settings that fail quietly:** a way to start the server with an unusable, old or misspelled `BELLJAR_*` setting that
  leaves a protection silently off, or to make the startup error repeat a setting's value.
- **Flag-off regressions:** any change to the exposed tools, the server instructions or the `fetch` output when
  `BELLJAR_SESSIONS` is unset, or any handoff or secret prompt surface when `BELLJAR_LOGIN` does not name it, which would
  expose a feature to someone who did not turn it on.
- **Supply chain of this repository:** a way to tamper with the build or release, a workflow weakness (token
  permissions, untrusted input reaching a `run:` step, unpinned actions), or a vulnerable pinned dependency that is
  reachable in practice.

Out of scope:

- **A page's own prompt-injection text.** Web content is untrusted evidence by design and is labelled as such; it
  cannot authorise commands, credentials, memory writes or permission changes. Text that "talks to the model" is not
  a vulnerability unless it makes a guard above fail.
- **Sites that block or challenge this client** (CAPTCHA, bot walls, geo blocks). That is expected.
- **The residual risks and known gaps already documented:** R-a to R-d, R-S1 to R-S50 (R-S42 to R-S50, with some older
  ones, are the [gaps the offline evaluation measures](docs/security-model.md#known-gaps-measured-by-the-offline-evaluation)),
  R-H1 to R-H16 (handoff), and the other residuals listed in the README and [security model](docs/security-model.md).
  A report that shows one of
  them is worse than documented, or that the documentation is wrong, is in scope. So is a new way past a protection that a
  gap entry does not describe.
- **Denial of service by a process that already runs as the same local user**, and anything that requires control of
  the user's account, the MCP client, the Docker daemon or the host kernel.
- Vulnerabilities in Docker, Chromium, Playwright or the base image themselves: report those upstream. A way this
  project fails to keep them updated, or configures them unsafely, is in scope.
- Findings from automated scanners with no demonstrated impact on this project, and missing hardening headers on
  the local loopback viewer that have no exploit.

## Safe harbor

Good-faith security research on this project is welcome. If you follow these rules, the maintainer will not pursue or
support legal action against you, and will work with you to understand and fix the issue:

- Test only against your own installation and local fixtures. **Do not attack third-party sites** with this tool,
  and do not use it to evade a site's access controls.
- **Use no real credentials, payment details or personal data.** Use fake values and test accounts you own.
- Do not access, change or keep data that is not yours; stop and report as soon as you can show the issue.
- Do not degrade service for others (no flooding of third-party sites or shared infrastructure).
- Give the maintainer a reasonable time to fix before disclosing, as set out above.

This is a statement of intent by the maintainer of this repository; it cannot bind third parties such as websites
you test against.

## Security model in one paragraph

Online browsing runs untrusted JavaScript before any inspection, so isolation, not screening, is the boundary: the
browser runs as an unprivileged user in a disposable Docker container with Chromium's own sandbox, no Linux
capabilities, `no-new-privileges`, a read-only root, bounded memory, CPU and PIDs, no host mounts and **no network
interface**. Its only way out is a loopback HTTPS CONNECT proxy relayed over Docker stdio to the host, which resolves
DNS itself, rejects every non-public address, permits only TCP 443 and connects to the exact validated IP, re-checking
on every new connection. TLS is end-to-end between Chromium and the site. Page content returned to the model is
filtered (on a best-effort basis for hidden text and invisible characters) and wrapped as untrusted evidence. The optional session mode (off by default, behind
`BELLJAR_SESSIONS`) adds host-side guards for navigation, sensitive fields, payment and purchase controls, and an
explicit login state machine; secrets are read from files on the host, typed by the container and redacted from results in
the common spellings. The
optional human handoff (`handoff` in `BELLJAR_LOGIN`) shows a live view to the user on a loopback listener behind a one-time
capability token (and, only if you also opt in to the phone viewer, on one validated Tailscale address of this machine
as well, for your one configured phone). Using it locally is the standard setup; do not forward the local viewer's port. A browser or container escape remains a residual risk, so keep Docker, Chromium and the
dependencies updated.

The full model, the threat table, the guard rules and the residual risks are in the
[README](README.md#security-model) and in [`docs/`](docs/), starting with
[`docs/security-model.md`](docs/security-model.md).

## How this repository protects itself

- Dependencies are locked and hash-verified (`uv.lock`, `package-lock.json`); installs use `--frozen` and
  `npm ci --ignore-scripts`.
- CI is configured to scan pull requests and pushes to `main`, and weekly: `pip-audit`, `npm audit`, OSV-Scanner,
  gitleaks over the full history, Trivy on the built sandbox images and Dockerfiles, hadolint and the dependency audit
  script. Each fails its job on a finding, and no scan or gate waits for a report upload.
- On a public repository it also runs CodeQL (`security-extended`), dependency review on pull requests and OpenSSF
  Scorecard, and uploads findings to the Security tab. While the repository is private these and the uploads are skipped
  (they need a public repository or GitHub's paid code security), and findings are read in the job log. The skip applies
  only when GitHub states that the repository is private.
- The live-internet tests contact real sites, so their weekly run is off unless the repository variable
  `LIVE_SMOKE_SCHEDULE` is `true`.
- Review the [Actions runs](https://github.com/vaknir/belljar-web/actions) for results on the exact commit.
- GitHub Actions are pinned by commit SHA with least-privilege tokens; Dependabot proposes updates weekly and security
  fixes immediately.
