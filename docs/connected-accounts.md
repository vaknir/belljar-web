# Connected accounts on macOS (experimental)

**Status: experimental, off by default.** Recommended deployments keep `BELLJAR_CONNECTIONS` unset and use ephemeral, container-only sessions (`type_secret` and/or local native handoff) where nothing persists after `browse_close`.

Opt-in desktop login for the person at this Mac. Agent browsing still runs in the disposable,
network-less Docker container. The login companion is a separate, sandboxed **host Chrome** process,
with its own temporary profile and a public-HTTPS-only proxy. It is not inside the Docker isolation
boundary. It never connects to your everyday Chrome profile. There is no agent API to inspect its
pages, take screenshots, type, or approve its dialogs.

## Enable

Requires macOS, Google Chrome installed in the normal location, Node on the MCP server's PATH,
and this checkout's installed dependencies and rebuilt online image:

```sh
uv sync --frozen
npm ci --ignore-scripts
sh scripts/setup-online.sh
```

Set these in your MCP server's environment and restart the MCP client:

```text
BELLJAR_SESSIONS=1
BELLJAR_CONNECTIONS=1
```

`BELLJAR_CONNECTIONS` takes `1` (on), or is unset, empty or `0` (off). It needs `BELLJAR_SESSIONS=1` and macOS: otherwise
the server refuses to start and says why.

The handoff (`handoff` in `BELLJAR_LOGIN`) is independent: its viewer, on this computer or on your phone, remains available
for anonymous sessions if enabled. Connected sessions cannot enter that viewer; reconnect in the native window
when authentication expires. The desktop flow needs someone at the Mac; it does not turn your
phone's Google login into a session on this computer. Google may still require verification or
reject automated Chrome launches. There is no bypass.

## User experience

1. Ask the agent to connect the website. It calls `browse_connect({"url":"https://www.booking.com/"})`. If no earlier
   login decision gave it a code for this site, this call opens nothing and returns `needs_user_decision`,
   `reason: request_code`: the agent writes the code in the chat and calls again.
2. The native **Belljar connection** dialog shows that [request code](session-mode.md#request-codes) first (continue only
   if your chat shows the same one), identifies the registrable site and explains access.
   Choose **Connect** to open the fresh Chrome window.
3. Sign in there yourself. Google sign-in can open a normal popup. Use the real browser keyboard,
   password manager or available verification methods. Passwords and codes never go into chat.
4. Switch back to the Belljar dialog after the website confirms sign-in. **Use once** keeps the site's
   cookies in this MCP process's memory until exit or seven days, whichever comes first.
   **Remember** saves encrypted cookies for up to seven days. **Cancel** imports nothing.
5. The agent calls `browse_connection_status()` and then `browse_open` for that site. You
   [approve the open](#approving-each-open) in a dialog. The agent then receives
   the ordinary guarded snapshot. It never receives a cookie value or the login browser's history.
6. `browse_close` discards the current container, preserving an approved connection.
   `browse_disconnect({"site":"booking.com"})` deletes the site's stored and in-memory cookies, cancels
   its pending login and closes the connected containers, those of other Belljar servers included. If an
   open/disconnect is already in progress in this server it returns `session_busy`; retry afterward.

`connected` means the user approved importing cookies, **not** that authentication was verified.
The agent must inspect the website for an authenticated state. Cookies alone cannot prove that.

## Approving each open

Belljar asks you every time an agent opens a site with a saved sign-in, for **Remember** and **Use once** alike. No setting
turns this off.

1. The first `browse_open` opens nothing. It returns `needs_user_decision`, `reason: request_code`: the agent writes the
   [request code](session-mode.md#request-codes) in the chat and calls again.
2. The second call shows one **Belljar connection** dialog with the code, the site, what the agent will be able to do, and the
   name the MCP client gives itself. That name is not verified. **Compare the code**, then choose **Open** or **Cancel**.
   Cancel is the default button, so a Return meant for another window does not approve.
3. **Open** approves this one open. The agent can then read any page of the site, subdomains included, until the session
   closes. The next `browse_open` asks again, with a new code.

Nothing opens in any other case. `browse_open` then returns `unavailable` with one of these reasons:

| `reason` | What happened |
|---|---|
| `approval_cancelled` | You chose Cancel. |
| `approval_timeout` | Nobody answered. The dialog closes after 40 seconds. |
| `approval_unavailable` | macOS could not show the dialog, for example because nobody is logged in at the screen. |
| `human_step_busy`, `human_step_limit` | [Another human step](session-mode.md#two-sessions-on-one-machine) was on screen. |
| `user_declined` | Two dialogs in 10 minutes were cancelled or not answered. This server shows no more until the 10 minutes are over. |
| `disconnected` | The site was disconnected while the dialog was up. The dialog closes and its answer no longer counts. |

If the approved open then fails (for example `session_busy` because every session slot is in use), the approval is used up.

**What the dialog does not stop:** an agent with a shell, or any other program running as your macOS user. It can read the
saved cookies and their key from disk, click the dialog, change Belljar's code or imitate the dialog. The dialog limits an
agent that has only Belljar's tools. For the rest, run the MCP backend [under a separate OS user](#enforcement-and-limits).

## More than one agent

Several Belljar servers share one vault. `browse_disconnect` in any of them:

1. replaces the site's revocation value and deletes the saved record at once. From then on no server can load the old
   access, including another's **Use once** copy in memory, and a sign-in that started earlier cannot save;
2. makes every other server close what holds the site: a browser that is open or still opening ends
   (`session_expired`, `reason: disconnected`; an open in flight returns `unavailable`, `reason: disconnected`, and no
   page), and a pending sign-in window is closed (`browse_connection_status` reports `disconnected`);
3. answers `disconnected` only after all of them have confirmed, each after removing its container. If one does not
   confirm within 25 s the answer is `unavailable`, `reason: access_still_in_use`: the saved cookies are gone, but
   **do not treat the access as removed**. Call it again, and revoke at the website if you need certainty.

Any of these agents can therefore end another's connected session; this is accepted
([R-S35](security-model.md#session-mode)). A dead server holds nothing: the kernel drops its hold. A server from before
this change takes no part ([R-S27](security-model.md#session-mode)); restart all of them after upgrading. Each server asks for
its own approval: what you approve in one opens nothing in another. Only one human
step, the sign-in window and the approval dialog included, runs at a time (`browse_connect` answers `unavailable`, `reason: human_step_busy`, and
after repeated refusals `human_step_limit`).

## What transfers, and what does not

Only valid, unexpired, Secure cookies for the exact registrable site and its subdomains transfer.
Both the host and the container validate scope and size. Google and other sites' cookies are excluded.
The whole login browser closes afterward. No browser profile, password database, localStorage,
IndexedDB, Google session or passkey transfers. Sites depending on those mechanisms or cookies
bound to a particular browser may need reconnection or may not work.

The connection is a credential: it may grant access to the site's account pages. There is currently
no per-path permission or separate account selector; one connection per registrable site is supported.
Never connect an identity provider itself, such as google.com.

## Enforcement and limits

- Site navigation, payment-host blocks, action checks, budgets, redaction and Docker isolation remain
  in force for agent browsing. Cookie values are added to host and container redaction before page load.
- Connected sessions always use read-only action policy, even when `BELLJAR_SESSION_AUTH_MODE=standard`.
  The container blocks every request that is not a GET or HEAD from the first load through the entire session,
  including background scripts and an `OPTIONS` a script sends itself (only the browser's own CORS preflights pass). This also blocks legitimate POST-based searches on some sites.
- This is **not a guarantee of no side effects**: some sites mutate state through GET requests.
  Existing heuristic purchase/control checks remain, with the residual risks in
  [security-model.md](security-model.md). Do not connect accounts with one-click purchases.
- There is no new purchase approval or reservation submission feature. The agent can research;
  the user completes purchases or other consequential actions directly on the website.
- Human login allows interaction with the selected site and the exact Google login host. It keeps
  HTTPS, public-address connection validation, bounded connections/bytes/time, payment-host blocks,
  no downloads/uploads, and no access to the everyday browser profile. It does not have the
  container's no-network/no-mount protection, nor its per-action payment heuristics. Only the human
  operates it; do not shop or transact in the login window.
- A same-user process with shell/debugger/file access can read the backend's memory, key or files,
  or impersonate native UI. Run the MCP backend under a separate OS identity if the agent itself
  has arbitrary local code execution. Hiding credentials from tool results is not a boundary
  against an agent with that backend's OS privileges.

## Storage and expiry

Defaults, outside the repository:

- Vault: `~/Library/Application Support/Belljar/connections/`
- Encryption key: `~/Library/Application Support/Belljar/keys/connections.key`

For one release after the rename from Phylax, both live in `~/Library/Application Support/Phylax/` instead while that
folder exists (and nothing is usable while a `Phylax` and a `Belljar` folder both exist). Check which one is in use before
you delete a vault or key by hand.

Directories are owner-only (0700), files owner-only (0600), and symlink files are refused.
Each site has an authenticated-encrypted record; writes are atomic and serialised by a lock in the vault.
Next to the records are lock files and, for a disconnected site, a random revocation value, all named by a hash
of the site. They are created only for a site that was connected or had a sign-in started; disconnecting a site that
never was writes nothing. The encryption key is a separate
local file, **not an OS Keychain item**. Encryption helps with accidental disclosure of a vault file;
it does not protect against someone who can also read the key, and neither does the approval dialog. Keep both out of backups shared with
others. Cookie access expires after seven days or the cookie's own expiry, whichever is sooner.
Expired records are removed on access, at MCP startup and hourly while the MCP runs; when it is off,
cleanup waits until next startup. Disconnect removes the active record, not external backups or
server-side sessions. Revoke those through the website's account/security settings when necessary.

Operators may override `BELLJAR_CONNECTION_DIR` and `BELLJAR_CONNECTION_KEY_FILE` with absolute paths (both need
`BELLJAR_CONNECTIONS=1`; a relative path stops the server at start).
Use separate private directories. Never put the key inside a synced or agent-readable workspace.
A missing/damaged key or corrupted record fails closed; do not replace the key while saved
connections exist. After recovering/removing affected records, reconnect on the website.

## Verification

```sh
uv run pytest -q tests/test_connections.py tests/test_open_approval.py tests/test_session_tools.py
node --test tests/desktop_login.test.cjs tests/session.test.cjs
BELLJAR_TEST_DESKTOP=1 uv run pytest -q tests/test_connections.py -k "real_native_companion or dialog_scripts"
BELLJAR_TEST_ONLINE=1 uv run pytest -q tests/test_session_e2e.py -k connection_cookie
```

The native smoke tests open and close a real Chrome window on example.com with no credentials, and compile the dialog
scripts without showing them. That the approval dialog appears and that its buttons work needs a person at a Mac.
The container test uses synthetic cookies to verify import before first load, redaction, blocked
background POSTs, reuse and disconnect. An end-to-end Google login still needs a person and is not
claimed by these automated tests.
