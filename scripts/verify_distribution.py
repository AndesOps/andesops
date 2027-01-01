"""Validate the exact wheel/source distribution pair and smoke-test an installed wheel."""

import argparse
from email.parser import BytesParser
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def project_version():
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]


def release_tag(version):
    match = re.fullmatch(r"(\d+\.\d+\.\d+)a(\d+)", version)
    require(match, "Only explicit alpha releases are supported by this workflow")
    return f"v{match[1]}-alpha.{match[2]}"


def paths_for(directory, version):
    wheel = directory / f"andesops-{version}-py3-none-any.whl"
    source = directory / f"andesops-{version}.tar.gz"
    require(wheel.is_file() and source.is_file(), "Expected wheel and source archive")
    require({p.name for p in directory.iterdir()} <=
            {wheel.name, source.name, "SHA256SUMS"}, "Unexpected distribution files")
    return wheel, source


def check_metadata(raw, version):
    parsed = BytesParser().parsebytes(raw)
    require(parsed["Name"] == "andesops" and parsed["Version"] == version,
            "Unexpected distribution name or version")
    require(parsed["Requires-Python"] == ">=3.12", "Unexpected Python compatibility")
    require(all("extra ==" in dep for dep in parsed.get_all("Requires-Dist", [])),
            "Unexpected runtime dependency")
    require(parsed["License-Expression"] == "Apache-2.0", "Unexpected license")


def verify_archives(wheel, source, version):
    with zipfile.ZipFile(wheel) as archive:
        names = set(archive.namelist())
        info = f"andesops-{version}.dist-info"
        modules = {p.relative_to(ROOT / "src").as_posix()
                   for p in (ROOT / "src/andesops").rglob("*.py")}
        require(modules <= names, "Wheel missing core modules")
        require(all(name in modules or name.startswith(info + "/") for name in names),
                "Unexpected wheel content")
        check_metadata(archive.read(info + "/METADATA"), version)
        for name in ("LICENSE", "NOTICE"):
            require(archive.read(f"{info}/licenses/{name}") == (ROOT / name).read_bytes(),
                    "License text missing or different")
        require("andesops = andesops.cli:main" in
                archive.read(info + "/entry_points.txt").decode(), "CLI entry point missing")
    with tarfile.open(source, "r:gz") as archive:
        names = {member.name for member in archive.getmembers()}
        prefix = f"andesops-{version}/"
        require(all(name == prefix[:-1] or name.startswith(prefix) for name in names),
                "Unexpected source archive root")
        require(all(member.isfile() or member.isdir() for member in archive.getmembers()),
                "Unexpected archive member type")
        require(all(prefix + name in names for name in (
            "pyproject.toml", "README.md", "LICENSE", "NOTICE", "src/andesops/cli.py",
            "tests/fixtures/synthetic.plan.json", "tests/fixtures/dependencies.plan.json",
        )), "Source archive missing required files")
        allowed = {"tests/fixtures/synthetic.plan.json", "tests/fixtures/dependencies.plan.json",
                   "tests/fixtures/terraform-modules/change.plan.json",
                   "tests/fixtures/terraform-graph/new.plan.json",
                   "tests/fixtures/inventory/network.plan.json",
                   "tests/fixtures/moved.plan.json",
                   *(f"tests/fixtures/azurerm/{name}.plan.json"
                     for name in ("rename", "remove-nsg", "tag", "weaken", "secure",
                                  "reduce", "restore", "smaller", "larger",
                                  "expose", "protect"))}
        for name in names:
            relative = name.removeprefix(prefix)
            require(not relative.endswith((".tfstate", ".tfplan", ".tfvars", ".plan.json"))
                    or relative in allowed, "Unexpected plan, state or variable file")
        stream = archive.extractfile(prefix + "PKG-INFO")
        require(stream is not None, "Source archive metadata missing")
        with stream:
            check_metadata(stream.read(), version)


def checksums(paths):
    return "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
                   for p in sorted(paths))


def run(args, cwd, expected=0):
    env = os.environ.copy()
    for name in ("PYTHONPATH", "PYTHONHOME"):
        env.pop(name, None)
    result = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True,
                            check=False, timeout=180)
    require(result.returncode == expected,
            f"{args[0]} returned {result.returncode}, expected {expected}: "
            f"{result.stderr[-2000:]}")
    return result.stdout


def smoke(wheel, version):
    fixture = ROOT / "tests/fixtures/dependencies.plan.json"
    with tempfile.TemporaryDirectory(prefix="andesops-wheel-") as directory:
        cwd = Path(directory)
        venv = cwd / "venv"
        run([sys.executable, "-m", "venv", str(venv)], cwd)
        binary_dir = venv / ("Scripts" if os.name == "nt" else "bin")
        python = binary_dir / ("python.exe" if os.name == "nt" else "python")
        cli = binary_dir / ("andesops.exe" if os.name == "nt" else "andesops")
        run([str(python), "-m", "pip", "--isolated", "install", "--no-index",
             "--no-deps", str(wheel)], cwd)
        actual = run([str(python), "-c",
                      "from importlib.metadata import version; print(version('andesops'))"], cwd)
        require(actual.strip() == version, "Installed version mismatch")
        run([str(cli), "--help"], cwd)
        command = [str(cli), "scan", "--plan", str(fixture), "--impact"]
        report = json.loads(run(command, cwd))
        require(report["analysis_status"] == "complete_within_scope", "Unexpected analysis status")
        require(report["impact_analysis"]["affected_pair_count"] == 3, "Unexpected impact")
        require(report["impact_analysis"]["unique_potentially_affected_resource_count"] == 2,
                "Unexpected impact count")
        gated = json.loads(run(command + ["--fail-on-destructive"], cwd, expected=2))
        require(gated["decision"] == "blocked_by_policy", "Unexpected gate decision")
        invalid = cwd / "invalid.json"
        invalid.write_text("not JSON", encoding="utf-8")
        run([str(cli), "scan", "--plan", str(invalid)], cwd, expected=3)
        run([str(python), "-m", "unittest", "discover", "-s", str(ROOT / "tests"), "-q"], cwd)
        print(f"PASS installed wheel {version}: CLI, policy, invalid input and unit tests")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", type=Path, default=ROOT / "dist")
    parser.add_argument("--tag")
    parser.add_argument("--write-checksums", action="store_true")
    parser.add_argument("--smoke", action="store_true")
    args = parser.parse_args()
    version = project_version()
    if args.tag is not None:
        require(args.tag == release_tag(version), "Git tag does not match package version")
    directory = args.dist.resolve()
    wheel, source = paths_for(directory, version)
    verify_archives(wheel, source, version)
    expected = checksums((wheel, source))
    manifest = directory / "SHA256SUMS"
    if args.write_checksums:
        manifest.write_text(expected, encoding="utf-8")
    else:
        require(manifest.read_text(encoding="utf-8") == expected, "SHA-256 manifest mismatch")
    if args.smoke:
        smoke(wheel, version)
    print(f"PASS distribution metadata, archive contents and SHA-256: {version}")


if __name__ == "__main__":
    main()
