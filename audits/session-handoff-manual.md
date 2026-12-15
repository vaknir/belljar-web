# Human handoff and Google sign-in: manual verification checklist

Results are filled in by the owner, not by the build. Nothing here was run by the build: no real Google sign-in and no contact
with Google or any CAPTCHA provider happened.

Setup for every run: `PHYLAX_SESSIONS=1 PHYLAX_LOGIN=handoff` (no `PHYLAX_TAILSCALE_PHONE`), image rebuilt with `sh scripts/setup-online.sh`,
no other live session running. Use a **secondary Google account** (it may be flagged as automated). Record the date, the
commit, the image id and the host OS for each section.

## M1 Real Google sign-in

Relying party chosen by the owner (record which): ______

- [ ] Agent opens the site, clicks "Sign in with Google": result is `needs_user_decision` `sso` with `handoff_available`.
- [ ] `handoff` action returns `handoff_active`; the viewer opens; input is disabled until the gate is answered.
- [ ] "Don't allow" ends the handoff as `cancelled`; the next agent call shows the site, never Google.
- [ ] After "Allow": identifier, password, phone prompt / 2-step step, consent screen are visible and usable in the viewer.
- [ ] Return to the site; Done; result has `idp_used: true`, a fresh snapshot, `guard_state.login: complete`.
- [ ] The agent cannot navigate to `accounts.google.com` afterwards (blocked/decision again), and Google cookies are gone
      (open the site's "Sign in with Google" again: Google asks for the account again).
- [ ] The relying party's own session is still logged in.
- [ ] If Google refused the browser: `idp_rejected_browser: true` in the result (record the page text; change nothing).
- [ ] Real request log of the Google identifier flow (host, method, path) recorded below, for `IDP_PROFILES`:

```
(paste hosts here)
```

Findings: ______

## M2 Real CAPTCHAs

For each of reCAPTCHA v2, hCaptcha and Cloudflare Turnstile (record a test page URL for each), with the commit guard armed
(after a login) and unarmed:

- [ ] Agent gets `needs_user_decision` `captcha`; `handoff` starts; the challenge is solvable in the viewer.
- [ ] The page proceeds after Done; the result is `ok` and the snapshot shows the post-CAPTCHA page.
- [ ] No request the page needed was blocked (`handoff.stats` / `blocked_state_changes` in the next result).
- [ ] Real POST hosts and paths recorded below; compare with `guards.CAPTCHA_POST` and update it from evidence only.

```
(paste host method path here)
```

Findings: ______

## M3 Viewer in real clients

- [ ] On macOS the link is delivered by the native prompt and is not in the result. For the checks below that need the link,
      use a client that gets it in the result (another OS), the elicitation option, or copy it from the opened browser tab.
- [ ] URL opened in T3 Code's preview: does the viewer work there? It must be a top-level page that KEEPS COOKIES for 127.0.0.1: the
      binding cookie is SameSite=Strict and there is no iframe route. If the preview frames the
      page or blocks cookies the viewer says "This browser blocks cookies for the viewer, or the page is inside a frame" and does not
      connect: record that, and open the link in a normal browser instead.
- [ ] A browser with cookies blocked for 127.0.0.1 gets that message (not "already open"). A raw `curl` of the link after you attached
      gets the 409 page that names cookies.
- [ ] Reload the viewer tab: it binds again and the bar says "opened 2 times".
- [ ] Relay check (R-H3): from a shell, forward a second local port to the listener (`socat TCP-LISTEN:<p2>,fork TCP:127.0.0.1:<p1>`)
      and open the forwarded address: the viewer works and says "opened 1 time". That is the silent path: record that you saw it.
- [ ] URL opened in Safari and in Chrome.
- [ ] Password-manager paste into the viewer works (or does not: record).
- [ ] Perceived latency of typing and clicking: ______
- [ ] T3 URL-elicitation probe (register `scripts/probe-t3-capabilities.py` as a stdio MCP server in T3 Code and call its `caps` tool and then `try_url_elicitation`;
      it prints the real `initialize` capabilities): does T3 Code advertise and render it? ______ If yes, set `PHYLAX_HANDOFF_PREFER_ELICITATION=1` and
      confirm the link is NOT in the tool result.
- [ ] Re-opening the link in the SAME browser works; opening it in another browser shows "already open in another window" (409)
      and the first window's bar says "opened 2 times".

## M4 Optional: other local user

- [ ] A second macOS user cannot use the listener: `curl http://127.0.0.1:<port>/` and a wrong token path answer 404; the right
      token WITHOUT the binding cookie gets 409 once the first viewer has attached, and the bar's counter went up.
- [ ] Probe from a shell as the agent would: `curl` the link after you opened it (409), and note that BEFORE you open it the same
      `curl` binds the handoff first (R-H3): the point of this check is that you then see the 409 and the counter.

## Sign-off

Reviewed by: ______  Date: ______  Flag may be enabled: yes / no
