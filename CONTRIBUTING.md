# Contributing to Belljar

Search [issues](https://github.com/vaknir/belljar-web/issues) for existing work. Open a bug report with a minimal public example or a feature request describing the research task. For security concerns, use [private reporting](SECURITY.md). Keep personal data and live credentials out of fixtures and logs.

Start a branch from main and follow [development setup](docs/development.md). Before opening a pull request run these checks from the repository root.

```sh
uv sync --frozen
npm ci --ignore-scripts
uv run --frozen ruff check src tests scripts
uv run --frozen pytest -q
node --test tests/*.test.cjs
```

`uv run --frozen python scripts/check-all.py` runs the last three, and checks the lockfile, side by side.

Include automated tests for each feature or fix. For a bug, demonstrate the regression with a test that fails on the previous code. If automation is impractical, explain why and include reproducible verification steps. Document user-visible behavior and update the unreleased changelog. State which network or Docker checks you skipped. Resolve warnings and failed checks before merging.

Submit a focused pull request with the security checklist completed. Explain how any change to browser permissions, data handling or network policy affects existing users. Contributions are under the repository’s Apache-2.0 license.
