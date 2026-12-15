# Third-party notices

Belljar Web is released under the [Apache License 2.0](LICENSE). The material listed here comes from other projects and keeps its
own license. This page covers third-party material **kept in this repository**. It does not list the dependencies you
install (`pyproject.toml` / `uv.lock`, `package.json` / `package-lock.json`) or the container images you build or pull:
those keep their own licenses.

## Playwright: seccomp profile (Apache License 2.0)

- **File:** [`sandbox/seccomp.json`](sandbox/seccomp.json), derived from `utils/docker/seccomp_profile.json` of
  [Playwright](https://github.com/microsoft/playwright), Copyright (c) Microsoft Corporation.
- **License and notice:** [third_party/playwright/LICENSE](third_party/playwright/LICENSE) and
  [third_party/playwright/NOTICE](third_party/playwright/NOTICE), unmodified copies of the upstream files at tag v1.65.1.
- **Changes:** compared with v1.65.1 (the Playwright version this project pins), the file here is **modified**. It adds
  one rule at the end of `syscalls`, which allows `chroot` (`SCMP_ACT_ALLOW`) for Chromium's namespace sandbox, with a
  `comment` saying so. Compared as JSON data, the other rules, their order and the other settings are the same. The
  comparison is with that tag; it does not say which upstream version the file was first copied from.

## Patchright / Playwright: Chromium switch list (Apache License 2.0)

- **Where:** the `PATCHRIGHT_SWITCHES` constant in [`sandbox/net_guard.cjs`](sandbox/net_guard.cjs), a copy of the lists
  of Chromium feature names that `patchright-core` 1.64.3 (a patched Playwright) passes to the browser
  (`chromiumSwitches`). A test compares it with the pinned package.
- **License:** the `patchright-core` package declares `Apache-2.0` in its `package.json`. The Apache License text is in
  [third_party/playwright/LICENSE](third_party/playwright/LICENSE).
- **Changes:** only the feature names are copied, into this project's own data structure; this project adds its own names
  in a separate constant.

## Public Suffix List (Mozilla Public License 2.0)

- **File:** [`data/public_suffix_list.dat`](data/public_suffix_list.dat), from
  <https://publicsuffix.org/list/public_suffix_list.dat>, kept unchanged as downloaded and pinned by SHA-256.
- **License:** MPL 2.0, as stated in the file's own header; text at <https://mozilla.org/MPL/2.0/>.
  The `.sha256` and `.meta.json` files beside it are this project's own.
