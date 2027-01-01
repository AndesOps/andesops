# Packaging and prereleases

AndesOps is a Python 3.12+ package with no runtime dependencies. Python
package version `0.1.0a10` corresponds to Git tag `v0.1.0-alpha.10`. The alpha
indicates incomplete integration validation; it is not ready for production safety
decisions.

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
membership in main's history, both package smoke jobs and checksums
before creating a public GitHub prerelease. The release job has
write access only to repository contents and uses the built-in token.
Do not move or reuse published tags.

A last job publishes the same files to PyPI. It waits for the approval of the owner in the
`pypi` environment, because a version published there cannot be replaced. PyPI recognizes the
workflow by its identity (trusted publishing), so no password or token is stored.

A stable release requires a separate decision and workflow change.

## Installing

`pip install andesops` installs the latest version from [PyPI](https://pypi.org/project/andesops/).
In a pipeline, install an exact one, such as `andesops==0.1.0a10`.

## Installing a validated wheel without PyPI

Download the matching release asset and SHA256SUMS from the
[releases page](https://github.com/AndesOps/andesops/releases).
On Linux verify `sha256sum -c SHA256SUMS` in the download directory; on macOS use
`shasum -a 256 -c SHA256SUMS`. Then:

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install --no-index --no-deps ./andesops-0.1.0a10-py3-none-any.whl
andesops scan --plan plan.json --impact
```

The installed CLI needs no checkout, GitHub account or network access.
