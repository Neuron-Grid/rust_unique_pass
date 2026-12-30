#!/bin/sh
set -eu

toolchain=nightly-2026-12-01
expected_cargo_fuzz='cargo-fuzz 0.13.2'
actual_cargo_fuzz=$(cargo +"$toolchain" fuzz --version)
[ "$actual_cargo_fuzz" = "$expected_cargo_fuzz" ] || {
    echo "Unexpected cargo-fuzz version" >&2
    exit 1
}

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT HUP INT TERM
corpus="$tmpdir/corpus"
mkdir "$corpus"
printf '\001\001' > "$corpus/required-classes"
printf '\377\000' > "$corpus/wide-symbol-policy"
log="$tmpdir/fuzz.log"

if ! cargo +"$toolchain" fuzz run --sanitizer address fuzz_target_1 "$corpus" -- \
    -runs=200 -max_len=3073 -max_total_time=30 -timeout=10 >"$log" 2>&1; then
    echo "Fuzz smoke failed" >&2
    exit 1
fi
# Report only numeric counters. A failure log may contain a reproducer.
awk '/^#[1-9][0-9]*[[:space:]]+DONE[[:space:]]+cov: [1-9][0-9]*/ {
    printf "ASan smoke: %d runs, cov: %d\n", substr($1, 2), $4
    observed = 1
}
END { if (!observed) { print "Missing fuzz coverage counters"; exit 1 } }' "$log"
