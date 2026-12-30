"""Run only from the protected main checkout. Never check out a mirrored ref."""

import http.client
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

PROJECT = "neuron-grid/rust_unique_pass"
SOURCE = f"https://gitlab.com/{PROJECT}.git"
DEST = "https://github.com/Neuron-Grid/rust_unique_pass.git"
GITHUB_PATH = "Neuron-Grid/rust_unique_pass.git"
MAIN = "refs/heads/main"
DEVELOP = "refs/heads/develop"


def require(condition, reason):
    if not condition:
        raise SystemExit(f"Mirror stopped: {reason}")


def credential(action):
    if action != "get":
        return
    fields = dict(line.rstrip("\n").split("=", 1) for line in sys.stdin if "=" in line)
    if (
        fields.get("protocol") == "https"
        and fields.get("host") == "github.com"
        and fields.get("path") == GITHUB_PATH
    ):
        print("username=x-access-token")
        print("password=" + os.environ["GITHUB_MIRROR_TOKEN"])
    else:
        print("quit=true")


def git(*args):
    # No runner checkout, inherited URL rewrites, hooks, tracing or credential stores.
    env = {
        "PATH": os.environ["PATH"],
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": "https",
    }
    cmd = ["git", "-c", "http.followRedirects=false"]
    if DEST in args:
        env["GITHUB_MIRROR_TOKEN"] = os.environ["GITHUB_MIRROR_TOKEN"]
        helper = "!python3 -I " + shlex.quote(str(Path(__file__).resolve()))
        cmd += [
            "-c",
            "credential.useHttpPath=true",
            "-c",
            "credential.helper=",
            "-c",
            "credential.helper=" + helper,
        ]
    result = subprocess.run([*cmd, *args], env=env, capture_output=True, check=False)
    require(result.returncode == 0, f"git {args[0]} failed")
    return result.stdout.decode().strip()


def refs(url, names):
    result = {}
    for line in git("ls-remote", "--refs", url, *names).splitlines():
        oid, name = line.split("\t")
        require(
            name in names and name not in result and re.fullmatch("[0-9a-f]{40}", oid),
            "unexpected ref",
        )
        result[name] = oid
    return result


def check_release(tag, sha):
    # A main pipeline has no protected-tag flag. Check GitLab itself, never a caller's flag.
    api = http.client.HTTPSConnection("gitlab.com", timeout=15)
    api.request("GET", f"/api/v4/projects/neuron-grid%2Frust_unique_pass/repository/tags/{tag}")
    response = api.getresponse()
    require(response.status == 200, "tag lookup failed")
    data = json.load(response)
    api.close()
    require(
        data["name"] == tag and data["protected"] is True and data["commit"]["id"] == sha,
        "tag is not protected at current main",
    )


def mirror():
    ci = os.environ
    require(
        ci.get("CI_SERVER_HOST") == "gitlab.com"
        and ci.get("CI_PROJECT_PATH") == PROJECT
        and ci.get("CI_COMMIT_BRANCH") == "main"
        and not ci.get("CI_COMMIT_TAG")
        and ci.get("CI_COMMIT_REF_PROTECTED") == "true"
        and ci.get("CI_ENVIRONMENT_NAME") == "github-mirror"
        and ci.get("CI_PIPELINE_SOURCE") in ("push", "schedule", "web"),
        "untrusted pipeline",
    )
    require(ci.get("GITHUB_MIRROR_TOKEN"), "missing GITHUB_MIRROR_TOKEN")
    require(DEST == "https://github.com/" + GITHUB_PATH, "unexpected credential destination")
    sha = ci["CI_COMMIT_SHA"]
    names = [MAIN, DEVELOP]
    tag = ci.get("MIRROR_RELEASE_TAG")
    if tag:
        require(
            ci["CI_PIPELINE_SOURCE"] == "web"
            and re.fullmatch(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", tag)
            and tuple(map(int, tag[1:].split("."))) > (0, 11, 0),
            "invalid release request",
        )
        names.append("refs/tags/" + tag)

    git("init", "--quiet", "--bare", "--template=")
    source = refs(SOURCE, names)
    require(len(source) == len(names) and source[MAIN] == sha, "missing ref or stale main")
    git("fetch", "--no-tags", "--no-recurse-submodules", SOURCE, *(f"{ref}:{ref}" for ref in names))
    for ref in names:
        require(git("rev-parse", "--verify", ref) == source[ref], "source changed during fetch")
    if tag:
        version = tomllib.loads(git("show", MAIN + ":Cargo.toml"))["package"]["version"]
        require(
            tag == "v" + version and git("rev-parse", names[-1] + "^{commit}") == sha,
            "release version or commit mismatch",
        )

    before = refs(DEST, names)
    updates = []
    for ref in names:
        if before.get(ref) == source[ref]:
            continue
        if ref in before:
            require(not ref.startswith("refs/tags/"), "tag object collision")
            # An unknown destination object cannot be an ancestor in this complete fetch.
            git("merge-base", "--is-ancestor", before[ref], source[ref])
        updates.append(f"{ref}:{ref}")

    if tag:
        check_release(tag, sha)
    require(refs(DEST, names) == before, "destination changed")
    require(refs(SOURCE, names) == source, "source changed")
    if updates:
        git("push", "--atomic", "--no-follow-tags", DEST, *updates)
    require(refs(DEST, names) == source, "destination verification failed")
    print(f"Verified {len(names)} refs, updated {len(updates)}")


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] in ("get", "store", "erase"):
        credential(sys.argv[1])
    else:
        require(len(sys.argv) == 1, "unexpected argument")
        require(
            git("rev-parse", "--verify", "HEAD^{commit}") == os.environ.get("CI_COMMIT_SHA"),
            "checkout does not match pipeline",
        )
        with tempfile.TemporaryDirectory() as directory:
            os.chdir(directory)
            mirror()
