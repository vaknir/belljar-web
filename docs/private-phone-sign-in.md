# Private phone sign-in (experimental)

Private forms let the person controlling a handoff fill a website's username/password fields without putting values in an
MCP call, tool result or conversation. The agent resumes with the existing guarded browser session after the person returns
control. This is not an API for giving an agent a password.

## Enable and use

Rebuild the online image (`sh scripts/setup-online.sh`), then restart your MCP server with:

```text
BELLJAR_SESSIONS=1
BELLJAR_LOGIN=handoff
BELLJAR_HANDOFF_CREDENTIALS=1
```

`BELLJAR_HANDOFF_CREDENTIALS` takes `1` (on), or is unset, empty or `0` (off), and needs `handoff` in `BELLJAR_LOGIN`:
otherwise the server refuses to start. It is off by default. For a phone, also set `BELLJAR_TAILSCALE_PHONE` to that phone's
Tailscale address. See [the phone viewer setup](human-handoff.md#using-the-viewer-from-your-phone-over-tailscale-experimental).

1. Open the handoff link on the pinned phone. Check the request code and the requested site, and approve any Google
   sign-in request.
2. Navigate to the username/password step in the remote website.
3. The private form appears when the login page is ready. If it cannot find the fields, open **Use the website manually**
   and choose **Enter login details** to try again, or operate the website directly.
4. Check the exact destination printed on the private form. Enter credentials yourself or manually choose the correct entry
   in your password manager. Select **Fill and review website**.
5. The form clears its local inputs immediately. Review the website, then press its own sign-in or continue button.
   Repeat for a later password step if necessary. Press **I’m signed in — continue** at the bottom when finished.

The inputs use `autocomplete="username"` and `autocomplete="current-password"`. Automatic matching to the remote website
does not work: the phone is visiting the viewer's address. Availability of the manual iPhone Passwords picker is device/browser
dependent and still needs a real-iPhone test. Password fields do not provide remote passkeys, Face ID authentication to the
website, CAPTCHA solving or a Google browser-rejection workaround. Use takeover for those steps.

## Boundaries

- The form lives inside a handoff, so it is covered by the one-human-step rule: only one handoff, password prompt or
  desktop sign-in runs at a time across all Belljar servers of your account.
- The viewer's top bar and the private form show the session's [request code](session-mode.md#request-codes). Type only
  if the chat you are signing in for shows the same code.
- The bound viewer's existing cookie, Origin checks, hello nonce, arming delay and SSO gate apply. Only `login` and `sso`
  handoffs offer the form; CAPTCHA and OTP handoffs do not.
- The container discovers fields without reading existing values. It keeps references to the exact page, document and
  input elements. Only unambiguous, visible, editable username/email and existing-password inputs in the top document are
  supported. Cross-origin forms, different forms for the two fields, new-password fields and embedded/shadow forms fail
  closed or remain unsupported.
- The offer names the exact HTTPS destination. It expires after 60 seconds, is consumed before an attempted fill, and is
  invalidated by navigation, target changes or viewer disconnect. At most ten offers are requested per handoff.
- The container checks the origin, document, field identities, types, visibility and form destinations again before any
  value is written. It never clicks Submit. A private fill closes the prior POST gesture window; the person must explicitly
  act in the website to authorize a new one. Existing GET side-effect limitations still apply.
- The browser registers all filled values for redaction before dispatching input/change events, including values a page
  echoes into ordinary text. Agent observation and actions remain paused until handoff ends. Container replies and viewer
  acknowledgements contain fixed status codes and field metadata, never credential values.
- Values travel in the bound viewer's WebSocket and the private Docker stdin pipe. The form and backend do not save a
  username/password vault, and no URL contains a credential. Redaction values remain in browser-process memory until the
  session/container ends. Ordinary Python/JavaScript memory is not guaranteed to be securely zeroized.

The current remote viewer uses HTTP/WebSocket **inside Tailscale's encrypted network**. It has no browser-level HTTPS
certificate; do not expose its listener through a public proxy, Funnel or an unprotected network. Adding HTML password
semantics does not make the viewer the Google/Booking.com origin. HTTPS hosting and native password-manager integration
are separate improvements.

The host handoff process and container browser necessarily process plaintext credentials in memory. They are trusted
components. This implementation does **not** establish a separate macOS-user credential service: an agent or attacker with
unrestricted access under the same OS identity can attack the backend, Docker or memory. Deploy the backend and its Docker
access under an independently restricted identity or host if that is in your threat model. No automatic provisioning of
OS accounts or privileged services is performed.

## Verification

```sh
uv run pytest -q tests/test_private_login.py tests/test_handoff.py tests/test_session_transport.py
node --test tests/private_login.test.cjs tests/handoff_viewer.test.cjs tests/session_handoff.test.cjs
BELLJAR_TEST_CHROME='/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' uv run pytest -q tests/test_handoff_browser.py
BELLJAR_TEST_ONLINE=1 uv run pytest -q tests/test_session_e2e_handoff.py -k private_credentials
```

Tests use synthetic credentials. Real Google/Booking.com sign-in and iPhone password-manager behavior require the person
to test them; passing synthetic tests does not establish those services' compatibility.
