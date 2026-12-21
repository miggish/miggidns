"""Bump the workspace and its local lockfile entries for a release."""

import argparse
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path


def next_version(text, bump):
    if not re.fullmatch(STABLE, text):
        sys.exit("Expected a stable version X.Y.Z without a v prefix")
    major, minor, patch = map(int, text.split("."))
    if bump == "patch":
        return f"{major}.{minor}.{patch + 1}"
    if bump == "minor":
        return f"{major}.{minor + 1}.0"
    if bump == "major":
        return f"{major + 1}.0.0"
    sys.exit("Choose patch, minor or major")


STABLE = r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}"


def numbers(version):
    return tuple(map(int, version.split(".")))


def plan(old, bump, candidate, tags):
    target = next_version(old, bump)
    highest = 0
    for tag in tags:
        match = re.fullmatch(rf"v({STABLE})(?:-rc\.([1-9][0-9]*))?", tag)
        if not match:
            sys.exit(f"Invalid release tag {tag}")
        base, suffix = match.groups()
        if numbers(base) > numbers(target) or (base == target and not suffix):
            sys.exit(f"Release conflicts with {tag}")
        if base == target:
            highest = max(highest, int(suffix))
    previous = f"v{target}-rc.{highest}" if highest else None
    return (f"{target}-rc.{highest + 1}" if candidate else target), previous


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def require_source(expected, actual):
    if actual != expected:
        sys.exit("main moved, review the new source before dispatching again")


def prepare(new):
    manifest = Path("Cargo.toml")
    lock = Path("Cargo.lock")
    source = manifest.read_text()
    old = tomllib.loads(source)["workspace"]["package"]["version"]
    if not re.fullmatch(rf"{STABLE}(?:-rc\.[1-9][0-9]*)?", new):
        sys.exit("Invalid proposed version")
    if numbers(new.split("-")[0]) <= numbers(old):
        sys.exit("Version must increase")

    current = f'version = "{old}"'
    replacement = f'version = "{new}"'
    header = f"[workspace.package]\n{current}"
    if source.count(header) != 1:
        sys.exit("Cannot locate the workspace version")
    updated = source.replace(header, f"[workspace.package]\n{replacement}")
    locked = lock.read_text()
    for path in Path("crates").glob("*/Cargo.toml"):
        package = tomllib.loads(path.read_text())["package"]
        if package["version"] != {"workspace": True}:
            continue
        name = package["name"]
        entry = f'[[package]]\nname = "{name}"\n'
        if locked.count(entry + current) != 1:
            sys.exit(f"Cannot locate {name} {old} in Cargo.lock")
        locked = locked.replace(entry + current, entry + replacement)
    manifest.write_text(updated)
    lock.write_text(locked)
    return new


def check_retry(tags, target, run):
    for tag in tags:
        if tag.startswith(f"v{target}-rc.") and f"Release-Run: {run}" in git(
            "log", "-1", "--format=%B", tag
        ).splitlines():
            sys.exit(f"Already tagged {tag}, retry its release workflow")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("bump", nargs="?")
    parser.add_argument("--candidate", action="store_true")
    parser.add_argument("--apply")
    parser.add_argument("--source")
    args = parser.parse_args()
    if args.apply:
        prepare(args.apply)
        return

    old = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["version"]
    tags = []
    if args.source:
        require_source(args.source, git("rev-parse", "origin/main"))
        tags = git("tag", "--list", "v*").splitlines()
    version, previous = plan(old, args.bump, args.candidate, tags)
    if args.source:
        check_retry(tags, version.split("-")[0], os.environ["GITHUB_RUN_ID"])
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
            print(f"Workspace and local lockfile packages from {old} to v{version}.", file=summary)
            if previous:
                parent = git("rev-parse", previous + "^")
                moved = "unchanged" if parent == args.source else "changed"
                print(f"Main {moved} since {previous} (source {parent}).", file=summary)
    print(prepare(version))


if __name__ == "__main__":
    main()
