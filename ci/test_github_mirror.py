"""Use real Git locally. Only the transports are replaced."""

import contextlib
import io
import json
import os
import secrets
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import github_mirror as mirror

RUN = subprocess.run
MAIN, DEV = "refs/heads/main", "refs/heads/develop"
TAG = "refs/tags/v0.12.0"
SOURCE = "https://gitlab.com/neuron-grid/rust_unique_pass.git"
DEST = "https://github.com/Neuron-Grid/rust_unique_pass.git"


def git(repo, *args, data=None):
    env = {
        "PATH": os.environ["PATH"],
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ALLOW_PROTOCOL": "file",
        "GIT_AUTHOR_NAME": "Test",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
    }
    return RUN(
        ["git", *args], cwd=repo, input=data, env=env, text=True, check=True, capture_output=True
    ).stdout.strip()


class MirrorTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source, self.dest = root / "source.git", root / "dest.git"
        for repo in (self.source, self.dest):
            repo.mkdir()
            git(repo, "init", "--bare", "--template=", "--object-format=sha1")
        manifest = git(
            self.source,
            "hash-object",
            "-w",
            "--stdin",
            data='[package]\nname="rust_unique_pass"\nversion="0.12.0"\n',
        )
        self.tree = git(self.source, "mktree", data=f"100644 blob {manifest}\tCargo.toml\n")
        self.main = self.advance(MAIN)
        self.dev = self.advance(DEV)
        git(self.source, "update-ref", "refs/heads/feature/test", self.main)
        git(self.source, "update-ref", "refs/tags/v0.11.0", self.dev)

        self.token = secrets.token_hex(24)
        self.enterContext(
            patch.dict(
                os.environ,
                {
                    "PATH": os.environ["PATH"],
                    "CI_SERVER_HOST": "gitlab.com",
                    "CI_PROJECT_PATH": "neuron-grid/rust_unique_pass",
                    "CI_COMMIT_BRANCH": "main",
                    "CI_COMMIT_REF_PROTECTED": "true",
                    "CI_ENVIRONMENT_NAME": "github-mirror",
                    "CI_PIPELINE_SOURCE": "push",
                    "CI_COMMIT_SHA": self.main,
                    "GITHUB_MIRROR_TOKEN": self.token,
                },
                clear=True,
            )
        )
        self.calls = []
        self.enterContext(patch.object(subprocess, "run", self.isolated_run))
        self.api = self.enterContext(patch.object(mirror.http.client, "HTTPSConnection"))

    def advance(self, ref, *parents):
        commit = git(self.source, "commit-tree", self.tree, *parents, "-m", ref)
        git(self.source, "update-ref", ref, commit)
        return commit

    def isolated_run(self, command, **kwargs):
        self.assertFalse(any(self.token in arg for arg in command))
        env = kwargs["env"]
        self.assertEqual("GITHUB_MIRROR_TOKEN" in env, DEST in command)
        self.assertEqual(env["GIT_ALLOW_PROTOCOL"], "https")
        env["GIT_ALLOW_PROTOCOL"] = "file"
        urls = {SOURCE: str(self.source), DEST: str(self.dest)}
        self.calls.append(command)
        return RUN([urls.get(arg, arg) for arg in command], **kwargs)

    def execute(self):
        out = io.StringIO()
        try:
            with (
                tempfile.TemporaryDirectory() as directory,
                contextlib.chdir(directory),
                contextlib.redirect_stdout(out),
                contextlib.redirect_stderr(out),
            ):
                mirror.mirror()
        finally:
            self.assertFalse(self.token in out.getvalue())

    def destination(self):
        return {
            ref: oid
            for oid, ref in (
                row.split() for row in git(self.dest, "show-ref", "--head").splitlines()
            )
        }

    def test_initial_update_and_noop(self):
        self.execute()
        self.assertEqual(self.destination(), {MAIN: self.main, DEV: self.dev})
        (push,) = [cmd for cmd in self.calls if "push" in cmd]
        self.assertEqual(
            push[push.index("push") :],
            ["push", "--atomic", "--no-follow-tags", DEST, MAIN + ":" + MAIN, DEV + ":" + DEV],
        )
        os.environ["CI_PIPELINE_SOURCE"] = "schedule"
        new_dev = self.advance(DEV, "-p", self.dev)
        self.execute()
        self.assertEqual(self.destination(), {MAIN: self.main, DEV: new_dev})
        new_main = self.advance(MAIN, "-p", self.main)
        os.environ.update(CI_COMMIT_SHA=new_main, CI_PIPELINE_SOURCE="web")
        self.execute()
        self.assertEqual(self.destination(), {MAIN: new_main, DEV: new_dev})
        self.calls.clear()
        self.execute()
        self.assertFalse(any("push" in cmd for cmd in self.calls))

    def test_github_only_tag_is_retained(self):
        git(self.source, "push", str(self.dest), f"{self.main}:refs/tags/github-only")
        self.execute()
        self.assertEqual(self.destination()["refs/tags/github-only"], self.main)

    def test_divergent_develop_blocks_entire_push(self):
        git(self.source, "push", str(self.dest), f"{self.main}:{DEV}")
        with self.assertRaises(SystemExit):
            self.execute()
        self.assertEqual(self.destination(), {DEV: self.main})

    def test_stale_pipeline_and_missing_branch(self):
        with patch.dict(os.environ, CI_COMMIT_SHA=self.dev), self.assertRaises(SystemExit):
            self.execute()
        git(self.source, "update-ref", "-d", DEV)
        with self.assertRaises(SystemExit):
            self.execute()
        self.assertFalse(any("push" in cmd for cmd in self.calls))

    def test_fetch_failure_cannot_push(self):
        def fail_fetch(command, **kwargs):
            if "fetch" in command:
                return subprocess.CompletedProcess(command, 1, b"", self.token.encode())
            return self.isolated_run(command, **kwargs)

        with (
            patch.object(subprocess, "run", fail_fetch),
            self.assertRaisesRegex(SystemExit, "^Mirror stopped: git fetch failed$"),
        ):
            self.execute()
        self.assertFalse(any("push" in cmd for cmd in self.calls))

    def test_failed_post_push_check_is_reported(self):
        original = mirror.refs

        def missing_after_push(url, names):
            if url == DEST and any("push" in cmd for cmd in self.calls):
                return {}
            return original(url, names)

        with (
            patch.object(mirror, "refs", missing_after_push),
            self.assertRaisesRegex(SystemExit, "destination verification failed"),
        ):
            self.execute()

    def test_rejected_contexts(self):
        for key, value in (
            ("CI_COMMIT_REF_PROTECTED", "false"),
            ("CI_PIPELINE_SOURCE", "merge_request_event"),
            ("CI_PROJECT_PATH", "fork/rust_unique_pass"),
            ("CI_SERVER_HOST", "gitlab.invalid"),
            ("CI_COMMIT_BRANCH", "develop"),
            ("CI_COMMIT_TAG", "v0.12.0"),
            ("CI_ENVIRONMENT_NAME", "crates-io-publish"),
            ("GITHUB_MIRROR_TOKEN", ""),
            ("MIRROR_RELEASE_TAG", "v0.12.0"),
        ):
            with patch.dict(os.environ, {key: value}), self.assertRaises(SystemExit):
                self.execute()
        self.assertFalse(self.calls)

    def test_bad_destination_and_credential_context(self):
        with (
            patch.object(mirror, "DEST", "https://github.com/wrong/repo.git"),
            self.assertRaises(SystemExit),
        ):
            self.execute()
        good = "protocol=https\nhost=github.com\npath=Neuron-Grid/rust_unique_pass.git\n\n"
        for context in (
            good,
            good.replace("https", "http"),
            good.replace("Grid", "Other"),
            good.replace("github.com", "github.com.invalid"),
        ):
            result = io.StringIO()
            with patch("sys.stdin", io.StringIO(context)), contextlib.redirect_stdout(result):
                mirror.credential("get")
            self.assertEqual(self.token in result.getvalue(), context == good)

    def test_source_and_destination_races(self):
        original = mirror.refs
        for moved in (SOURCE, DEST):
            seen = 0

            def racing(url, names, moved=moved):
                nonlocal seen
                if url == moved:
                    seen += 1
                    if seen == 2:
                        if url == SOURCE:
                            self.dev = self.advance(DEV, "-p", self.dev)
                        else:
                            git(self.source, "push", str(self.dest), f"{self.dev}:{DEV}")
                return original(url, names)

            with patch.object(mirror, "refs", racing), self.assertRaises(SystemExit):
                self.execute()
        self.assertFalse(any("push" in cmd for cmd in self.calls))

    def release(self, protected=True):
        os.environ.update(CI_PIPELINE_SOURCE="web", MIRROR_RELEASE_TAG="v0.12.0")
        response = self.api.return_value.getresponse.return_value
        response.status = 200
        response.read.return_value = json.dumps(
            {"name": "v0.12.0", "protected": protected, "commit": {"id": self.main}}
        ).encode()

    def test_annotated_tag_object_and_commit(self):
        self.release()
        git(self.source, "tag", "-a", "v0.12.0", self.main, "-m", "release")
        self.execute()
        self.api.assert_called_with("gitlab.com", timeout=15)
        self.api.return_value.request.assert_called_with(
            "GET", "/api/v4/projects/neuron-grid%2Frust_unique_pass/repository/tags/v0.12.0"
        )
        self.assertEqual(self.destination()[TAG], git(self.source, "rev-parse", TAG))
        self.assertNotEqual(self.destination()[TAG], self.main)
        self.assertEqual(git(self.dest, "rev-parse", TAG + "^{commit}"), self.main)

    def test_collision_same_commit_different_object(self):
        self.release()
        git(self.source, "tag", "-a", "v0.12.0", self.main, "-m", "release")
        git(self.source, "push", str(self.dest), f"{self.main}:{TAG}")
        with self.assertRaisesRegex(SystemExit, "tag object collision"):
            self.execute()
        self.assertEqual(self.destination(), {TAG: self.main})

    def test_unprotected_wrong_commit_and_lightweight_tag(self):
        self.release(False)
        git(self.source, "update-ref", TAG, self.dev)
        with self.assertRaisesRegex(SystemExit, "commit mismatch"):
            self.execute()
        git(self.source, "update-ref", TAG, self.main)
        with self.assertRaisesRegex(SystemExit, "not protected"):
            self.execute()
        self.release()
        self.execute()
        self.assertEqual(self.destination()[TAG], self.main)

    def test_old_invalid_or_mismatched_version(self):
        self.release()
        git(self.source, "update-ref", "refs/tags/v0.13.0", self.main)
        for name in ("v0.11.0", "v01.0.0", "v0.12.0\n", "v0.13.0"):
            with patch.dict(os.environ, MIRROR_RELEASE_TAG=name), self.assertRaises(SystemExit):
                self.execute()
        self.assertFalse(any("push" in cmd for cmd in self.calls))


if __name__ == "__main__":
    unittest.main()
