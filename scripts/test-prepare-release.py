"""Exercise the release script on copies of the workspace manifests."""

import os
import runpy
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


release = runpy.run_path(str(ROOT / "scripts/prepare-release.py"))


class ReleasePlan(unittest.TestCase):
    def test_candidates_and_stable(self):
        plan = release["plan"]
        tags = ["v0.2.2", "v0.2.2-rc.15"]
        self.assertEqual(plan("0.2.2", "patch", True, tags), ("0.2.3-rc.1", None))
        tags += ["v0.2.3-rc.9", "v0.2.3-rc.2"]
        self.assertEqual(plan("0.2.2", "patch", True, tags), ("0.2.3-rc.10", tags[-2]))
        self.assertEqual(plan("0.2.2", "patch", False, tags), ("0.2.3", tags[-2]))

    def test_invalid_or_conflicting(self):
        for old in ["v0.2.2", "0.02.2", "0.2", "0.2.2-rc.1"]:
            with self.assertRaises(SystemExit):
                release["plan"](old, "patch", True, [])
        for tag in ["v0.2.3", "v0.3.0", "v0.2.3-rc.0", "v0.2.3-rc.01", "v0.2.3-rc.x"]:
            with self.assertRaises(SystemExit):
                release["plan"]("0.2.2", "patch", False, [tag])

    def test_drift_and_retry_after_lost_push_response(self):
        with self.assertRaises(SystemExit):
            release["require_source"]("base", "moved")
        retry = release["check_retry"]
        with patch.dict(retry.__globals__, git=lambda *args: "Release-Run: 42"):
            retry([], "0.2.3", "42")
            with self.assertRaisesRegex(SystemExit, "Already tagged"):
                retry(["v0.2.3-rc.1", "v0.2.3-rc.2"], "0.2.3", "42")

    def test_dry_run_isolation(self):
        workflow = (ROOT / ".github/workflows/prepare-release.yml").read_text()
        read, write = workflow.split("\n  write:")
        for operation in ["create-github-app-token", "secrets.", "write-release.sh", "git push"]:
            self.assertNotIn(operation, read)
        self.assertIn("&& !inputs.dry_run && inputs.sign_off", write.split("steps:")[0])


class WriteRelease(unittest.TestCase):
    def test_ref_updates(self):
        # Keep both network clients behind shell functions, including on failure.
        harness = r"""
git() {
    case "$1" in
        add|fetch) ;;
        write-tree|rev-parse) echo tree ;;
        push) echo "$*" ;;
        *) exit 1 ;;
    esac
}
gh() {
    case "$2" in
        setup-git) ;;
        */git/trees) cat >/dev/null; echo tree ;;
        */git/commits) echo commit ;;
        */commits/commit)
            jq -n --arg message "$message" --argjson verified "$VERIFIED" '
                {author:{login:"miggish[bot]"},committer:{login:env.COMMITTER},
                 parents:[{sha:"source"}],commit:{message:$message,tree:{sha:"tree"},
                 verification:{verified:$verified}}}' ;;
        */git/ref/heads/main) echo "$MAIN" ;;
        *) exit 1 ;;
    esac
}
source scripts/write-release.sh
"""
        for version, main, verified, committer, expected in [
            ("0.2.3", "source", "true", "web-flow", "push --atomic origin commit:refs/tags/v0.2.3 commit:refs/heads/main"),
            ("0.2.3-rc.1", "source", "true", "web-flow", "push --atomic origin commit:refs/tags/v0.2.3-rc.1"),
            ("0.2.3", "drift", "true", "web-flow", ""),
            ("0.2.3", "source", "false", "web-flow", ""),
            ("0.2.3", "source", "true", "other", ""),
        ]:
            with self.subTest(version=version, main=main, verified=verified):
                result = subprocess.run(
                    ["bash", "-c", harness], cwd=ROOT, capture_output=True, text=True,
                    env=dict(os.environ, GITHUB_REPOSITORY="fixture/repo", GITHUB_SHA="source",
                             GITHUB_RUN_ID="42", GITHUB_ACTOR="tester", GITHUB_ACTOR_ID="1",
                             GITHUB_STEP_SUMMARY=os.devnull, VERSION=version, MAIN=main,
                             VERIFIED=verified, COMMITTER=committer),
                )
                self.assertEqual(result.returncode == 0, bool(expected), result.stderr)
                self.assertEqual(result.stdout.strip(), expected)
                if verified == "false" or committer != "web-flow":
                    self.assertIn("Release verification failed", result.stderr)
                if main == "drift":
                    self.assertIn("Expected main at source", result.stderr)


class PrepareRelease(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for file in [ROOT / "Cargo.toml", ROOT / "Cargo.lock", *ROOT.glob("crates/*/Cargo.toml")]:
            target = self.root / file.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(file, target)
        # A tagged RC also runs this suite. Start each bump from a stable fixture.
        manifest = self.root / "Cargo.toml"
        version = tomllib.loads(manifest.read_text())["workspace"]["package"]["version"]
        for file in [manifest, self.root / "Cargo.lock"]:
            file.write_text(file.read_text().replace(f'version = "{version}"', 'version = "0.2.2"'))

    def bump(self, choice):
        return subprocess.run(
            [sys.executable, ROOT / "scripts/prepare-release.py", choice],
            cwd=self.root, capture_output=True, text=True,
        )

    def test_bumps(self):
        manifest = self.root / "Cargo.toml"
        lock = self.root / "Cargo.lock"
        old = tomllib.loads(manifest.read_text())["workspace"]["package"]["version"]
        major, minor, patch = map(int, old.split("."))
        packages = tomllib.loads(lock.read_text())["package"]
        for choice, expected in [
            ("patch", f"{major}.{minor}.{patch + 1}"),
            ("minor", f"{major}.{minor + 1}.0"),
            ("major", f"{major + 1}.0.0"),
        ]:
            result = self.bump(choice)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), expected)
            self.assertEqual(tomllib.loads(manifest.read_text())["workspace"]["package"]["version"], expected)
            for package in packages:
                if "source" not in package:
                    package["version"] = expected
            self.assertEqual(tomllib.loads(lock.read_text())["package"], packages)

    def test_invalid_choice(self):
        before = {name: (self.root / name).read_bytes() for name in ("Cargo.toml", "Cargo.lock")}
        self.assertNotEqual(self.bump("latest").returncode, 0)
        for name in ("Cargo.toml", "Cargo.lock"):
            self.assertEqual((self.root / name).read_bytes(), before[name])


if __name__ == "__main__":
    unittest.main()
