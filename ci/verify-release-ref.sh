#!/bin/sh
set -eu

fail() {
    echo "Release reference verification failed" >&2
    exit 1
}

[ "${CI_PROJECT_PATH:-}" = "neuron-grid/rust_unique_pass" ] || fail
[ "${CI_SERVER_HOST:-}" = "gitlab.com" ] || fail
[ "${CI_PIPELINE_SOURCE:-}" = "push" ] || fail
[ "${CI_COMMIT_REF_PROTECTED:-}" = "true" ] || fail

tag=${CI_COMMIT_TAG:-}
[ -n "$tag" ] || fail
printf '%s\n' "$tag" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' || fail

package_id=$(cargo pkgid --manifest-path Cargo.toml --locked --offline) || fail
case "$package_id" in
    path+file://*#rust_unique_pass@*) package_version=${package_id##*#rust_unique_pass@} ;;
    path+file://*#*) package_version=${package_id##*#} ;;
    *) fail ;;
esac
[ "$tag" = "v$package_version" ] || fail

shallow=$(git rev-parse --is-shallow-repository) || fail
[ "$shallow" = "false" ] || fail

expected_sha=${CI_COMMIT_SHA:-}
local_sha=$(git rev-parse --verify 'HEAD^{commit}') || fail
[ -n "$expected_sha" ] && [ "$local_sha" = "$expected_sha" ] || fail

if ! git diff --quiet || ! git diff --cached --quiet; then
    fail
fi
untracked=$(git ls-files --others --exclude-standard) || fail
[ -z "$untracked" ] || fail

main_ref=refs/heads/main
tag_ref="refs/tags/$tag"
remote_refs=$(git ls-remote origin "$main_ref" "$tag_ref" "$tag_ref^{}") || fail

read_ref() {
    printf '%s\n' "$remote_refs" | awk -v ref="$1" '
        $2 == ref { print $1; count++ }
        END { if (count != 1) exit 1 }
    '
}

main_sha=$(read_ref "$main_ref") || fail
tag_object_sha=$(read_ref "$tag_ref") || fail
read_optional_ref() {
    printf '%s\n' "$remote_refs" | awk -v ref="$1" '
        $2 == ref { sha = $1; count++ }
        END {
            if (count > 1) exit 1
            if (count == 1) print sha
        }
    '
}
if tag_commit_sha=$(read_optional_ref "$tag_ref^{}"); then
    [ -n "$tag_commit_sha" ] || tag_commit_sha=$tag_object_sha
else
    fail
fi

for sha in "$expected_sha" "$local_sha" "$main_sha" "$tag_object_sha" "$tag_commit_sha"; do
    case "$sha" in
        ''|*[!0-9a-fA-F]*) fail ;;
    esac
    [ "${#sha}" -eq 40 ] || [ "${#sha}" -eq 64 ] || fail
done

[ "$main_sha" = "$expected_sha" ] || fail
[ "$tag_commit_sha" = "$expected_sha" ] || fail
