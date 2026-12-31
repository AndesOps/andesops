# Packaging and private preview releases

AndesOps is a Python 3.12+ package with no runtime dependencies. The proposed
first alpha has Python package version `0.1.0a1` and Git tag
`v0.1.0-alpha.1`. The alpha indicates incomplete integration validation; it is
not ready for production safety decisions.

## Continuous validation

The Package and Release workflow builds a source distribution and a universal
wheel from it, validates metadata, checks archive contents and computes SHA-256.
The two smoke jobs download the same artifacts and install the wheel in a new
virtual environment outside the checkout, with no package index access. They
exercise the CLI, policy exits 0/2/3 and the existing unit tests on Python 3.12
and 3.13. Build tools are version-pinned in CI and SOURCE_DATE_EPOCH uses the
commit timestamp; this is not a claim of bit-for-bit reproducible archives.

On pull requests and updates to main, artifacts are retained for 14 days only.
These runs do not publish a GitHub Release.

## Owner-controlled release

After review and merge, the owner may create the matching Git tag on the
approved main commit and push it. The workflow verifies tag/version agreement,
membership in main's history, both package smoke jobs, checksums and private
repository visibility before creating a GitHub prerelease. The release job has
write access only to repository contents and uses the built-in token; it does
not publish to PyPI or any public registry. Do not move or reuse published tags.
A stable release requires a separate decision and workflow change.

## Installing a validated wheel

Download the matching release asset and SHA256SUMS using an authorized account.
On Linux verify `sha256sum -c SHA256SUMS` in the download directory; on macOS use
`shasum -a 256 -c SHA256SUMS`. Then:

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install --no-index --no-deps ./andesops-0.1.0a1-py3-none-any.whl
andesops scan --plan plan.json --impact
```

The installed CLI needs no checkout or GitHub credentials. Access to download
a private GitHub Release asset, however, still requires repository read access.
A package-scoped private registry (such as a container image in GHCR) is a
future distribution option for labs without source access. Until then,
cross-repository integration remains pending; no new secret is required by
the packaging workflow.
