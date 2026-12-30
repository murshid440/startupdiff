# Releasing

Publishing is prepared, not live. Nothing is uploaded until the manual
steps below are done and a `v*` tag is pushed.

## One-time setup (manual)

1. **GitHub environment**: repository Settings → Environments → new
   environment named exactly `pypi`. Add yourself as a required reviewer
   and restrict deployment to tags matching `v*`.
2. **PyPI account**: register at pypi.org, verify the email, enable 2FA
   (mandatory for publishing) and save the recovery codes.
3. **Pending publisher**: pypi.org → account → Publishing → "Add a new
   pending publisher" with exactly:

   | Field | Value |
   | --- | --- |
   | PyPI project name | `startupdiff` |
   | Owner | `murshid440` |
   | Repository | `startupdiff` |
   | Workflow filename | `publish.yml` |
   | Environment name | `pypi` |

   A pending publisher does not reserve the name; create it close to the
   release and publish promptly after.

## Release steps

1. Bump `version` in `pyproject.toml`, add a `CHANGELOG.md` entry and update
   the version strings in `tests/test_distribution.py`.
2. Merge to `main` with CI green. Optionally rehearse: run the Publish
   workflow manually (`workflow_dispatch`) — it builds, runs
   `twine check --strict` and smoke-tests the wheel, but cannot publish
   outside a tag. The `release-files` artifact holds the `.pyz` and
   `SHA256SUMS` for the GitHub release; only `python-dist` goes to PyPI.
3. Tag and push: `git tag v0.1.1 && git push origin v0.1.1`. The workflow
   refuses to publish if the tag does not match the `pyproject.toml`
   version.
4. Approve the `pypi` environment deployment when prompted. Upload uses
   PyPI trusted publishing (OIDC) — no API token is stored anywhere — and
   generates PEP 740 attestations.
5. Verify on a clean machine or venv: `pipx install startupdiff` and
   `startupdiff --version`. Check the PyPI page renders (README, MIT
   license, classifiers, changelog link), then add a PyPI badge to the
   README.

PyPI versions are immutable and filenames cannot be reused, even after
deletion. A bad release is fixed by publishing a new version, never by
re-uploading.

## Homebrew

Homebrew comes after PyPI, via a personal tap (homebrew-core needs
notability this project does not have yet): a separate
`murshid440/homebrew-tap` repository holding `Formula/startupdiff.rb`,
installed with `brew install murshid440/tap/startupdiff`. The formula's
`url` and `sha256` come from the published PyPI sdist, so it can only be
finished after the first PyPI release. A draft formula is kept with the
release notes for 0.1.1; test it with `brew install --build-from-source`
and `brew audit --strict --online` before announcing it. Every release
then means bumping `url` and `sha256` in the tap.
