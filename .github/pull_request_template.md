## What and why

<!-- One or two sentences. Link the relevant issue if there is one. -->

## Security checklist

Tick every line, or write "n/a" and why. Do not describe an unpatched vulnerability in this PR: report it
privately first (see SECURITY.md).

- [ ] **Guards and flags:** I did not touch a guard (`guards.py`, `session_guards.cjs`, the payment, login, sensitive-field or
      commit-window rules, the relay/network validation) or a setting (`config.py`: `BELLJAR_SESSIONS`, `BELLJAR_LOGIN`, ...), **or** I
      explain below what changed and why it is not a weakening.
- [ ] **Flag-off pins:** with the flags unset, `list_tools`, the server instructions and the `fetch` output are unchanged, and the
      flag-off byte-identity tests still pass without being edited.
- [ ] **Tests that bite:** every behaviour change or fix has a test that fails without the fix (I checked by reverting it).
- [ ] **New sandbox module:** any new `sandbox/*.cjs` is added to the `COPY` line of `sandbox/Dockerfile.online`
      (CI checks this), and `docs/` lists it.
- [ ] **Image rebuilt:** if `sandbox/`, `package*.json` or a Dockerfile changed, I rebuilt with `sh scripts/setup-online.sh`
      and ran the Docker-gated tests (`BELLJAR_TEST_DOCKER=1 uv run pytest -q`).
- [ ] **No secrets:** no credential, token, cookie, real account, real card or personal data in code, tests, fixtures,
      logs or docs. Test secrets are visibly fake and, if a scanner flags one, the gitleaks allowlist entry is precise
      (file and exact value).
- [ ] **No new egress or privilege:** no new network destination, container capability, mount, port or listener, and no new
      dependency, or I justify each below. Lockfiles are regenerated, not hand-edited.
- [ ] **Locally green:** `uv run ruff check src tests scripts`, `uv run pytest -q`, `npm ci --ignore-scripts && node --test tests/*.test.cjs`.

## Notes for the reviewer

<!-- Anything above you ticked "n/a" or explained, residual risks, follow-ups. -->
