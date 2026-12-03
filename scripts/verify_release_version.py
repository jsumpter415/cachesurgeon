#!/usr/bin/env python3
"""Pre-publish version gate for CacheSurgeon release and workflow_dispatch builds.

Verifies exact version consistency across:
1. Triggering release tag (`v<version>`) or explicit manual `expected_version`.
2. Optional source tree (`pyproject.toml` and `cachesurgeon/__init__.py`).
3. Built wheel filename, `.dist-info/METADATA` Version, and packaged `cachesurgeon/__init__.py`.
4. Built sdist filename, `PKG-INFO` Version, packaged `pyproject.toml`, and `cachesurgeon/__init__.py`.
5. Optional PyPI JSON check ensuring the intended version is not already published.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
import tarfile
import tomllib
import urllib.error
import urllib.request
import zipfile
from email.parser import Parser
from pathlib import Path

_VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[A-Za-z0-9.\-+]*)$")
_TAG_RE = re.compile(r"^v(?P<ver>[0-9]+\.[0-9]+\.[0-9]+(?:[A-Za-z0-9.\-+]*))$")


class VersionGateError(RuntimeError):
    """Raised when release metadata, artifacts, or PyPI state fail validation."""


def _parse_init_version(source: str, origin: str) -> str:
    tree = ast.parse(source, filename=origin)
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "__version__":
                    val = ast.literal_eval(node.value)
                    if isinstance(val, str) and val.strip():
                        return val.strip()
    raise VersionGateError(f"Could not find string __version__ assignment in {origin}")


def _resolve_intended_version(
    *,
    event_name: str,
    release_tag: str,
    expected_version: str,
    git_ref: str,
) -> str:
    ev = event_name.strip()
    tag = release_tag.strip()
    exp = expected_version.strip()
    ref = git_ref.strip()

    if exp and not _VERSION_RE.match(exp):
        raise VersionGateError(
            f"expected_version {exp!r} must be a bare PEP 440 version without a leading 'v' (e.g. '0.2.1')."
        )

    if ev == "release":
        if not tag:
            raise VersionGateError("Release workflow requires a release tag (e.g. 'v0.2.1').")
        m = _TAG_RE.match(tag)
        if not m:
            raise VersionGateError(f"Release tag {tag!r} must match 'v<version>' (e.g. 'v0.2.1').")
        intended = m.group("ver")
        if exp and exp != intended:
            raise VersionGateError(
                f"expected_version ({exp!r}) disagrees with release tag ({tag!r} -> {intended!r})."
            )
        return intended

    if ev == "workflow_dispatch":
        if not exp:
            raise VersionGateError(
                "Manual workflow_dispatch publish requires an explicit 'expected_version' input (e.g. '0.2.1')."
            )
        if ref.startswith("refs/tags/"):
            ref_tag = ref[len("refs/tags/") :]
            m = _TAG_RE.match(ref_tag)
            if not m:
                raise VersionGateError(f"Tag ref {ref!r} must match 'refs/tags/v<version>'.")
            if m.group("ver") != exp:
                raise VersionGateError(
                    f"Manual expected_version ({exp!r}) disagrees with tag ref ({ref!r})."
                )
        return exp

    # Direct / local invocation without a GitHub event name
    if not tag and not exp:
        raise VersionGateError(
            "Provide --expected-version or --release-tag so an intended version can be enforced."
        )
    if tag:
        m = _TAG_RE.match(tag)
        if not m:
            raise VersionGateError(f"Release tag {tag!r} must match 'v<version>' (e.g. 'v0.2.1').")
        tag_ver = m.group("ver")
        if exp and exp != tag_ver:
            raise VersionGateError(
                f"expected_version ({exp!r}) disagrees with release tag ({tag!r} -> {tag_ver!r})."
            )
        return tag_ver
    return exp


def _check_pypi_unpublished(version: str, pypi_json_url: str) -> None:
    try:
        req = urllib.request.Request(
            pypi_json_url,
            headers={"Accept": "application/json", "User-Agent": "cachesurgeon-version-gate/1.0"},
        )
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return
        raise VersionGateError(f"PyPI check failed with HTTP {exc.code} for {pypi_json_url}") from exc
    except (OSError, ValueError) as exc:
        raise VersionGateError(f"PyPI check failed for {pypi_json_url}: {exc}") from exc

    releases = payload.get("releases") or {}
    if version in releases:
        raise VersionGateError(
            f"Version {version!r} is already published on PyPI ({pypi_json_url}); bump to an unpublished version."
        )


def verify_release_version(
    *,
    dist_dir: Path,
    project_root: Path | None = None,
    event_name: str = "",
    release_tag: str = "",
    expected_version: str = "",
    git_ref: str = "",
    check_pypi: bool = False,
    pypi_json_url: str = "https://pypi.org/pypi/cachesurgeon/json",
) -> str:
    """Validates source, wheel, sdist, trigger metadata, and PyPI status; returns intended version."""
    intended = _resolve_intended_version(
        event_name=event_name,
        release_tag=release_tag,
        expected_version=expected_version,
        git_ref=git_ref,
    )

    if project_root is not None:
        pyproject_path = project_root / "pyproject.toml"
        init_path = project_root / "cachesurgeon" / "__init__.py"
        if not pyproject_path.is_file():
            raise VersionGateError(f"Missing {pyproject_path}")
        if not init_path.is_file():
            raise VersionGateError(f"Missing {init_path}")
        pyproject_ver = str(tomllib.loads(pyproject_path.read_text(encoding="utf-8"))["project"]["version"]).strip()
        init_ver = _parse_init_version(init_path.read_text(encoding="utf-8"), str(init_path))
        if pyproject_ver != intended:
            raise VersionGateError(
                f"pyproject.toml version ({pyproject_ver!r}) != intended version ({intended!r})."
            )
        if init_ver != intended:
            raise VersionGateError(
                f"cachesurgeon/__init__.py __version__ ({init_ver!r}) != intended version ({intended!r})."
            )

    wheels = sorted(dist_dir.glob("*.whl"))
    sdists = sorted(dist_dir.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        raise VersionGateError(
            f"Expected exactly 1 wheel and 1 sdist in {dist_dir}, found wheels={wheels}, sdists={sdists}"
        )
    wheel_path, sdist_path = wheels[0], sdists[0]

    expected_whl_prefix = f"cachesurgeon-{intended}-"
    if not wheel_path.name.startswith(expected_whl_prefix):
        raise VersionGateError(
            f"Wheel filename {wheel_path.name!r} does not start with {expected_whl_prefix!r}."
        )
    expected_sdist_name = f"cachesurgeon-{intended}.tar.gz"
    if sdist_path.name != expected_sdist_name:
        raise VersionGateError(
            f"Sdist filename {sdist_path.name!r} != {expected_sdist_name!r}."
        )

    wheel_meta = ""
    wheel_init = ""
    with zipfile.ZipFile(wheel_path) as zf:
        for name in zf.namelist():
            if name.endswith(".dist-info/METADATA"):
                wheel_meta = zf.read(name).decode("utf-8")
            elif name == "cachesurgeon/__init__.py":
                wheel_init = zf.read(name).decode("utf-8")
    if not wheel_meta:
        raise VersionGateError(f"Missing .dist-info/METADATA in {wheel_path.name}")
    if not wheel_init:
        raise VersionGateError(f"Missing cachesurgeon/__init__.py in {wheel_path.name}")
    wheel_meta_ver = str(Parser().parsestr(wheel_meta)["Version"] or "").strip()
    wheel_init_ver = _parse_init_version(wheel_init, f"{wheel_path.name}:cachesurgeon/__init__.py")
    if wheel_meta_ver != intended:
        raise VersionGateError(f"Wheel METADATA Version ({wheel_meta_ver!r}) != {intended!r}.")
    if wheel_init_ver != intended:
        raise VersionGateError(f"Wheel __version__ ({wheel_init_ver!r}) != {intended!r}.")

    sdist_pkg_info = ""
    sdist_pyproject = ""
    sdist_init = ""
    with tarfile.open(sdist_path, "r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            parts = member.name.split("/", 1)
            if len(parts) != 2:
                continue
            rel = parts[1]
            if rel == "PKG-INFO":
                fobj = tf.extractfile(member)
                assert fobj is not None
                sdist_pkg_info = fobj.read().decode("utf-8")
            elif rel == "pyproject.toml":
                fobj = tf.extractfile(member)
                assert fobj is not None
                sdist_pyproject = fobj.read().decode("utf-8")
            elif rel == "cachesurgeon/__init__.py":
                fobj = tf.extractfile(member)
                assert fobj is not None
                sdist_init = fobj.read().decode("utf-8")
    if not sdist_pkg_info or not sdist_pyproject or not sdist_init:
        raise VersionGateError(f"Incomplete metadata files inside sdist {sdist_path.name}")
    sdist_pkg_ver = str(Parser().parsestr(sdist_pkg_info)["Version"] or "").strip()
    sdist_pyproject_ver = str(tomllib.loads(sdist_pyproject)["project"]["version"]).strip()
    sdist_init_ver = _parse_init_version(sdist_init, f"{sdist_path.name}:cachesurgeon/__init__.py")
    if sdist_pkg_ver != intended:
        raise VersionGateError(f"Sdist PKG-INFO Version ({sdist_pkg_ver!r}) != {intended!r}.")
    if sdist_pyproject_ver != intended:
        raise VersionGateError(f"Sdist pyproject.toml version ({sdist_pyproject_ver!r}) != {intended!r}.")
    if sdist_init_ver != intended:
        raise VersionGateError(f"Sdist __version__ ({sdist_init_ver!r}) != {intended!r}.")

    if check_pypi:
        _check_pypi_unpublished(intended, pypi_json_url)

    return intended


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify release version agreement before PyPI upload.")
    parser.add_argument("--dist-dir", type=Path, required=True)
    parser.add_argument("--project-root", type=Path, default=None)
    parser.add_argument("--event-name", default="")
    parser.add_argument("--release-tag", default="")
    parser.add_argument("--expected-version", default="")
    parser.add_argument("--git-ref", default="")
    parser.add_argument("--check-pypi", action="store_true")
    parser.add_argument("--pypi-json-url", default="https://pypi.org/pypi/cachesurgeon/json")
    parser.add_argument("--github-output", type=Path, default=None)
    args = parser.parse_args(argv)

    try:
        intended = verify_release_version(
            dist_dir=args.dist_dir.resolve(),
            project_root=args.project_root.resolve() if args.project_root else None,
            event_name=args.event_name,
            release_tag=args.release_tag,
            expected_version=args.expected_version,
            git_ref=args.git_ref,
            check_pypi=args.check_pypi,
            pypi_json_url=args.pypi_json_url,
        )
    except VersionGateError as exc:
        print(f"[version-gate] ERROR: {exc}", file=sys.stderr)
        return 1

    if args.github_output is not None:
        with args.github_output.open("a", encoding="utf-8") as fh:
            fh.write(f"expected_version={intended}\n")

    print(f"[version-gate] OK version={intended}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
