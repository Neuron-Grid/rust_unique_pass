#!/bin/sh
set -eu

repo_root=$(CDPATH= cd "$(dirname "$0")/.." && pwd)
tmp_root=$(mktemp -d "${TMPDIR:-/tmp}/rupass-release-ref.XXXXXX")
trap 'rm -rf "$tmp_root"' 0
trap 'exit 1' 1 2 3 15
mkdir "$tmp_root/bin"

cat > "$tmp_root/bin/git" <<'MOCK_GIT'
#!/bin/sh
case "$1" in
    rev-parse)
        case "$2" in
            --is-shallow-repository) printf '%s\n' "${TEST_SHALLOW:-false}" ;;
            --verify) printf '%s\n' "$TEST_SHA" ;;
            *) exit 2 ;;
        esac
        ;;
    diff)
        [ "${TEST_DIRTY:-false}" = false ]
        ;;
    ls-files)
        if [ "${TEST_UNTRACKED:-false}" = true ]; then
            printf '%s\n' generated-file
            exit 0
        fi
        exit 0
        ;;
    ls-remote)
        [ "${TEST_REMOTE_FAIL:-false}" = false ] || exit 1
        [ "$2" = origin ] || exit 1
        [ "$3" = refs/heads/main ] && [ "$4" = "refs/tags/$TEST_TAG" ] && [ "$5" = "refs/tags/$TEST_TAG^{}" ] || exit 2
        if [ -n "$TEST_MAIN" ]; then printf '%s\trefs/heads/main\n' "$TEST_MAIN"; fi
        printf '%s\trefs/tags/%s\n' "$TEST_TAG_OBJECT" "$TEST_TAG"
        case "${TEST_PEELED:-absent}" in
            absent) ;;
            once)
                printf '%s\trefs/tags/%s^{}\n' "$TEST_TAG_PEELED" "$TEST_TAG"
                ;;
            duplicate)
                printf '%s\trefs/tags/%s^{}\n' "$TEST_TAG_PEELED" "$TEST_TAG"
                printf '%s\trefs/tags/%s^{}\n' "$TEST_TAG_PEELED" "$TEST_TAG"
                ;;
            invalid)
                printf 'not-a-sha\trefs/tags/%s^{}\n' "$TEST_TAG"
                ;;
            *) exit 2 ;;
        esac
        ;;
    *) exit 2 ;;
esac
MOCK_GIT
cat > "$tmp_root/bin/cargo" <<'MOCK_CARGO'
#!/bin/sh
[ "$*" = "pkgid --manifest-path Cargo.toml --locked --offline" ] || exit 2
printf '%s\n' "${TEST_PACKAGE_ID:-path+file:///project#0.11.0}"
MOCK_CARGO
chmod +x "$tmp_root/bin/git" "$tmp_root/bin/cargo"

export PATH="$tmp_root/bin:$PATH"
export CI_SERVER_HOST=gitlab.com
export CI_PROJECT_PATH=neuron-grid/rust_unique_pass
export CI_PIPELINE_SOURCE=push
export CI_COMMIT_REF_PROTECTED=true
export CI_COMMIT_TAG=v0.11.0
export TEST_TAG=v0.11.0
export CI_COMMIT_SHA=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
export TEST_SHA=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
export TEST_MAIN=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
export TEST_TAG_OBJECT=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
export TEST_TAG_PEELED=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
export TEST_PEELED=absent
export TEST_SHALLOW=false
export TEST_DIRTY=false
export TEST_UNTRACKED=false
export TEST_REMOTE_FAIL=false
export TEST_PACKAGE_ID=path+file:///project#0.11.0

check() {
    name=$1
    expected=$2
    shift 2
    if env "$@" sh "$repo_root/ci/verify-release-ref.sh" >/dev/null 2>&1; then
        actual=0
    else
        actual=$?
    fi
    if [ "$actual" -ne "$expected" ]; then
        echo "FAIL: $name (exit $actual, expected $expected)" >&2
        exit 1
    fi
    echo "PASS: $name"
}

check "explicit package ID" 0 'TEST_PACKAGE_ID=path+file:///project#rust_unique_pass@0.11.0'
check "unverifiable package ID" 1 'TEST_PACKAGE_ID=unknown'
check "lightweight tag at main" 0 'TEST_PEELED=absent'
check "annotated tag at main" 0 'TEST_PEELED=once' 'TEST_TAG_OBJECT=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
check "64-character object IDs" 0 'TEST_PEELED=absent' 'CI_COMMIT_SHA=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' 'TEST_SHA=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' 'TEST_MAIN=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' 'TEST_TAG_OBJECT=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
check "main missing" 1 'TEST_MAIN='
check "main moved" 1 'CI_COMMIT_SHA=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' 'TEST_SHA=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' 'TEST_MAIN=cccccccccccccccccccccccccccccccccccccccc' 'TEST_TAG_OBJECT=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' 'TEST_PEELED=absent'
check "tag points elsewhere" 1 'TEST_MAIN=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' 'TEST_TAG_OBJECT=dddddddddddddddddddddddddddddddddddddddd'
check "duplicate peeled ref" 1 'TEST_TAG_OBJECT=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' 'TEST_PEELED=duplicate'
check "invalid peeled SHA" 1 'TEST_PEELED=invalid'
check "shallow checkout" 1 'TEST_PEELED=absent' 'TEST_TAG_OBJECT=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' 'TEST_SHALLOW=true'
check "dirty checkout" 1 'TEST_SHALLOW=false' 'TEST_DIRTY=true'
check "untracked file" 1 'TEST_DIRTY=false' 'TEST_UNTRACKED=true'
check "remote unavailable" 1 'TEST_UNTRACKED=false' 'TEST_REMOTE_FAIL=true'
check "unprotected tag" 1 'TEST_REMOTE_FAIL=false' 'CI_COMMIT_REF_PROTECTED=false'
check "non-push pipeline" 1 'CI_COMMIT_REF_PROTECTED=true' 'CI_PIPELINE_SOURCE=web'
check "wrong GitLab host" 1 'CI_PIPELINE_SOURCE=push' 'CI_SERVER_HOST=gitlab.example'
check "wrong project" 1 'CI_SERVER_HOST=gitlab.com' 'CI_PROJECT_PATH=fork/rust_unique_pass'
check "noncanonical version" 1 'CI_PROJECT_PATH=neuron-grid/rust_unique_pass' 'CI_COMMIT_TAG=v0.011.0' 'TEST_TAG=v0.011.0'
check "package version mismatch" 1 'CI_COMMIT_TAG=v0.12.0' 'TEST_TAG=v0.12.0'
check "invalid commit SHA length" 1 'CI_COMMIT_TAG=v0.11.0' 'TEST_TAG=v0.11.0' 'CI_COMMIT_SHA=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' 'TEST_SHA=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' 'TEST_MAIN=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' 'TEST_TAG_OBJECT=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
