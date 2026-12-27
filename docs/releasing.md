# Belljar 1.6.2 release checklist

The checked-in browser digest is deliberately null. Development wheels accept only an exact local image ID. Public wheels require a multi-architecture GHCR digest. Keep development artifacts private. Never publish a wheel built directly from this checkout.

## Public version checks

Use the [latest public GitHub release](https://github.com/vaknir/belljar-web/releases/latest), [npm latest](https://registry.npmjs.org/belljar-web/latest) and [PyPI](https://pypi.org/pypi/belljar-web/json) to verify publication. A draft, a tag or a source version is insufficient. Once all three match, update the changelog publication status and the website’s install commands, source checkout, guides and metadata together. Keep historical studies and videos labeled with the version they actually used.

## Local rehearsal

Use macOS or Linux with uv, Python 3.13.15+, Node 24, npm and a running Docker daemon. Start from a clean, reviewed checkout. Build the online image using the pinned base in the Dockerfile. If using an existing image, confirm that it matches this revision.

```sh
uv sync --frozen
uv lock --check
npm ci --ignore-scripts
uv run --frozen python scripts/update-feeds.py retire
uv run --frozen ruff check src tests scripts
uv run --frozen pytest -q
node --test tests/*.test.cjs
docker build -f sandbox/Dockerfile.online -t belljar:preview .
image=$(docker image inspect --format '{{.Id}}' belljar:preview)
work=$(mktemp -d)
uv build --out-dir "$work/wheels"
uv run --frozen python scripts/test-installed.py --locked "$work"/wheels/*.whl
uv run --frozen python scripts/test-installed.py "$work"/wheels/*.whl
uv venv --python '>=3.13.15,<3.14' "$work/env"
uv pip install --python "$work/env/bin/python" "$work"/wheels/*.whl
"$work/env/bin/belljar" setup --local-image "$image" --prepare-only
"$work/env/bin/belljar" doctor
uv run --frozen python scripts/build-release.py portable "$work"/wheels/*.whl "$work/out" --candidate
# On macOS use macos instead of portable to test pkgbuild. On Linux use linux for dpkg-deb.
```

Use a disposable user for actual client edits. Test setup and uninstall with existing JSON and TOML clients. Verify basic and optimized tool lists, a public fetch and a session. Check that a failed upgrade keeps the previous browser and that rollback works after a successful update. Check the opt-in search lifecycle on a free port. Test on a clean Mac and Debian host before enabling native downloads. Run the live benchmark only with consent and avoid publishing any saved page content or account information.

## Before tagging

1. Review tracked and untracked changes. Include the new installer, browser modules, package metadata, tests, scripts and docs. Exclude local client settings, installer backups, browser state, test captures and demo drafts. Confirm the repository owner and remote are vaknir/belljar-web.
2. Keep published installation instructions on the latest available version until both registries are verified. At release, use one version across pyproject.toml, uv.lock, packaging/browser.json, packaging/npm/package.json, server.json, tests and installation examples. Keep the browser protocol synchronized with session_limits.py. Keep the MCP ownership comment in the README. Review the license and third-party notices for all shipped assets.
3. Check ownership of the PyPI project belljar-web, unscoped npm package belljar-web and GitHub tap vaknir/homebrew-tap. A missing public listing does not guarantee availability. Verify the repository is public before publishing public package metadata.
4. Restrict the GitHub environments `browser-release`, `apple-signing`, `release` and `registries` to version tags. On GitHub Pro, [required reviewers](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments) become available after the repository is public. Add them before publishing. The workflow refuses publication while the repository is private. Protect version tags. Restrict release dispatch to maintainers. The preview environment needs no secrets. Enable Actions package writes for this repository. Allow the native Linux ARM64 runner and macOS 15 runner.
5. Set up [PyPI trusted publishing](https://docs.pypi.org/trusted-publishers/) and [npm trusted publishing](https://docs.npmjs.com/trusted-publishers/) for vaknir/belljar-web, release.yml and environment registries. For a first npm publication where the publisher cannot yet be linked, publish the verified tgz interactively from the authorized npm account and configure trusted publishing for later releases. For the first release, select only the PyPI upload if npm still needs its first interactive publication. Leave both uploads off for a draft-only run.
6. For the Apple signing environment, set INSTALLER_P12 and APPLE_KEY to base64-encoded Developer ID Installer certificate plus private key (.p12) and notarization API key (.p8), respectively. Set P12_PASSWORD, SIGN_IDENTITY, APPLE_KEY_ID and APPLE_ISSUER. Keep macos unchecked until ready. No unsigned macOS installer is attached to a public draft.
7. Run Belljar release manually with all boxes unchecked. It tests both image architectures and prepares private, unpinned rehearsal packages. Check completed main branch CI and security checks on the exact reviewed commit. Rerun checks after changing visibility so the public-only checks run too.

## Publish deliberately

- Create a protected version tag such as v1.6.2 on the reviewed commit. Run `sh scripts/check-release.sh` before dispatch and stop on failure. Dispatch Belljar release on that tag with publish and immutable_releases_verified selected. This uploads browser images to GHCR and creates a GitHub draft. The pypi and npm checkboxes independently authorize public uploads after the draft. Inspect the draft before approving the registries environment. The macos checkbox includes a signed and notarized package.
- On first publication, approve the native builds, then make the [GHCR package public](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry) before approving the package job. The anonymous pull must succeed. Check each platform digest, the index digest and the packaged browser.json. Never rebuild a published version or move its tag.
- Check SHA256SUMS and test the exact draft artifacts in fresh environments. When publishing individually use `uv publish belljar_web-*.whl belljar_web-*.tar.gz` and `npm publish --access public ./belljar-web-1.6.2.tgz` in a clean directory containing only the verified release. If a registry fails, inspect already published hashes and rerun only the failed upload job for a missing version. Do not restart the full release workflow. Do not republish an existing version.
- Edit the draft notes, remove pre-release wording from the installation docs when channels become available, and publish the GitHub release. Put the generated belljar.rb in Formula/belljar.rb in vaknir/homebrew-tap. Test `brew install vaknir/tap/belljar` and `brew test vaknir/tap/belljar` on a clean machine.
- Once both packages resolve publicly, authenticate as vaknir with the official [MCP publisher](https://modelcontextprotocol.io/registry/quickstart). From a clean directory with the released server.json, run `mcp-publisher login github` and `mcp-publisher publish`. Verify the entry and both package launch commands with setup complete. The workflow leaves this public submission and the tap change to the maintainer.
- For a broken release, stop promotion, document the issue, yank the affected Python release or deprecate its npm version as appropriate, and publish the fix under a fresh patch version. Preserve older immutable images for rollback.

## Verify the release provenance

For releases built with the attestation step, download the release assets together into an empty directory. Set `TAG` to the protected version tag that you intended to install. Verify the checksum manifest against the repository, workflow and tag before trusting its file hashes.

```sh
gh attestation verify SHA256SUMS --repo vaknir/belljar-web \
  --signer-workflow vaknir/belljar-web/.github/workflows/release.yml \
  --source-ref "refs/tags/${TAG:?Set the expected release tag}" \
  --deny-self-hosted-runners --bundle provenance.sigstore.json
sha256sum --check SHA256SUMS
```

Run the checksum command only after verification succeeds. On macOS, use `shasum -a 256 -c SHA256SUMS`. The bundle signs the manifest and release artifacts. It is created after the manifest and is not listed inside it. Older releases without a bundle cannot be verified this way.

The npm smoke test installs a locally built tarball using a temporary SHA-512 lockfile, offline and with lifecycle scripts disabled. This tests the exact archive built by the job. The independently verifiable origin comes from the protected release attestation.

### Release inventory and immutability

Before publishing, enable immutable releases in the repository settings. Run `sh scripts/check-release.sh` with an authenticated maintainer account immediately before dispatch. Stop on any error. Only after success, check `immutable_releases_verified` in the dispatch form. This is a manual attestation. The workflow rejects unchecked publication requests, but its Actions token lacks Administration read permission to independently inspect the setting. Recheck before publishing the draft. Check the draft before publishing, since the published assets and tag will be locked.

Compare the runtime dependency inventory in `python-lock.cdx.json` with the frozen Python lock. This inventory covers the tested lock. A wheel installation can resolve different versions within the declared ranges. The npm launcher bundles that same wheel and declares no npm runtime dependencies. Inspect `browser-amd64.cdx.json` and `browser-arm64.cdx.json` from the individual tested images. These CycloneDX inventories describe components, not vulnerability findings. The workflow verifies every asset against the bundle, workflow, tag and commit before creating a draft. A local rehearsal has no GitHub identity and cannot produce that proof.
