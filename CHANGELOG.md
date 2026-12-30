# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

## [0.12.0]

### Breaking
- In the published 0.11.0 crate, `FlowReport.password` has type
  `Zeroizing<String>`. Version 0.12.0 replaces it with `SecureString`.
  Previously `report.password.as_str()` returned `&str`. Handle the
  `Option<&str>` returned by `SecureString::as_str()` or use
  `report.password.try_as_str()?` to propagate the UTF-8 error. This is a source-level API
  change. The `SecureString` keeps the final password in locked memory and
  zeroizes its protected region on drop. Do not copy it into an ordinary
  `String` unless the caller accepts that copy's different protection scope.
- `build_report_output` now returns `Result<ReportOutput<'_>>`. Use
  `build_report_output(&report, &args, &bundle)?` before accessing the
  borrowed output fields. Invalid UTF-8 fails with `GenerationFailed`.
  The deprecated `produce_secure_password` still returns a zeroizing, unlocked
  string on success.

### Added
- **Password policy options**: Added optional ASCII-only and character exclusion
  rules, minimum counts for each character class, a UTF-8 byte limit, a limit
  on repeated consecutive characters, and first/last character class rules.
  Policy feasibility is checked before candidate search, and generated results
  must satisfy the selected constraints.
- **Automation output modes**: Added `--automation`, `--output-fd`,
  `--status-json`, and `--require-no-dump`. Automation is non-interactive and
  strict. Password output uses one line, an explicitly requested descriptor is
  caller-owned and never falls back to stdout, and status JSON excludes secrets.

### Changed
- Public Rust generation functions now reject `timeout_ms` outside
  10–3,600,000 ms and `min_score` outside 0–4 before requesting randomness.
  This also applies to the explicit score override. Previously accepted
  out-of-range inputs fail.
- Both password searches yield after batches of 32 failed attempts. Dropping
  the future stops retries. An evaluation already in progress runs to completion.
- Strict target failures use the selected language in quiet, porcelain and
  automation modes. The one-line status JSON format is unchanged.
- Interactive prompts, retries and input diagnostics moved from stdout to
  stderr, including in normal mode. Successful reports and requested strength
  results remain on stdout. `--quiet` and `--porcelain` retain one-line output.
- `--all` now accepts and honors `--symbols-set`. Overlap between custom
  symbols and an enabled ASCII class is rejected when an explicit minimum
  or endpoint constraint makes class membership ambiguous.
- Generation now reuses preallocated zeroizing buffers. The legacy
  `produce_secure_password` evaluates each candidate immediately.
- Randomness still comes from the OS. Statistics use a monotonic clock for
  elapsed time and count successful requests under a single lock.
- Removed the optional `zeroize_derive` dependency but retained its feature
  name for compatibility. Tokio's `time` feature is test-only.
- GitLab publishing requires a protected canonical version tag matching the
  manifest and current main tip, successful checks and a manual action.
- **Input and password limits**: Unified the 15–1024 Unicode scalar-value
  length range and 3072-byte UTF-8 ceiling. Reject control, format-control,
  default-ignorable, line-separator, and paragraph-separator characters.
- **Strength reporting**: Distinguish estimated guesses from theoretical
  generator entropy. Report evaluated character count separately from total
  length when zxcvbn's 100-character evaluation limit applies.
- **Memory-protection documentation**: Clarified platform requirements and
  that zeroization does not guarantee removal of every copy outside the
  protected buffers. Documented that `SecureMemory::try_unlock` requires an
  all-zero region, does not erase data, does not relock on later writes, and
  does not change dump-exclusion state. Drop still zeroizes the full region.
- **CLI contracts**: Documented prompt, password, warning, and error streams;
  Unix-only `--output-fd`; the 10–3,600,000 ms timeout range; and exit codes
  0–3. Corrected the strength label to identify the reported bit value as
  log2 estimated guesses rather than generator entropy.
- **Development baseline**: Document Rust 1.101.0 Stable and 64-bit Linux,
  macOS, and Windows targets. The README describes develop, while the
  crates.io package may not include unreleased changes.

### Security
- **Final password flow now stores secrets in `SecureString`**:
  The generated password is now promoted into locked secure memory at the end
  of the time-budgeted generation loop and remains in `SecureString` through
  `GenerationOutcome`, `FlowReport`, and CLI rendering. The transient search
  candidates still use `Zeroizing<String>` for performance, but the selected
  final password no longer stays in a plain `String` wrapper on the main flow.
- **CLI rendering now uses defensive UTF-8 extraction for passwords**:
  `build_report_output` no longer assumes direct `&str` access from the stored
  password. It now calls `SecureString::try_as_str()` and maps an unexpected
  UTF-8 failure to `GenerationError::GenerationFailed`, keeping the output path
  explicit and fail-closed.
- **Unified `--symbols-set` validation across CLI and interactive paths**:
  The interactive special-character prompt (`ask_special_chars`) now reuses
  the same `parse_symbols_set` validator as the `--symbols-set` CLI flag.
  Previously the interactive path bypassed the 128-char / 256-byte DoS
  hard caps, allowing a user (or an automated stdin feeder) to supply an
  arbitrarily large custom symbols set through prompts. Failures from the
  shared validator are mapped to `GenerationError::InvalidCharset`
  (exit code `2`).
- **Control character rejection in `--symbols-set`**: `parse_symbols_set`
  now rejects any input containing `char::is_control()` code points, which
  covers C0/C1 control characters (LF, CR, TAB, ESC, BEL, NUL, etc.) and
  ANSI escape sequences. This prevents terminal-injection style payloads
  from being embedded in generated passwords via a crafted symbols set.
  Normal punctuation, ASCII space, and printable multi-byte characters
  (for example `∞`, `€`) continue to be accepted. The check is applied
  uniformly on the CLI argument path, the interactive path, and therefore
  on the final output.
- **Hardened `deny.toml` supply-chain guards**:
  - `[advisories]` now pins `version = 2` (cargo-deny schema v2, which
    makes `vulnerability` and `unsound` default to `deny`) and sets
    `yanked = "deny"` explicitly, so any dependency that is yanked from
    the registry fails the build.
  - `[bans]` promotes `wildcards` from `allow` to `deny`, preventing any
    future `version = "*"` requirement from sneaking into `Cargo.toml`.
  - `[sources]` promotes `unknown-registry` and `unknown-git` from `warn`
    to `deny`, so an unapproved registry or git source can no longer be
    introduced silently. `allow-registry` continues to permit only
    `crates.io`, and `allow-git` remains empty. Verified with
    `cargo deny check advisories licenses bans sources` (cargo-deny
    0.19.0): 0 errors, 0 warnings.

## [0.11.0]

### Security
- **Local DoS hardening for `--symbols-set`**: A multi-byte custom symbols
  set combined with a large `--password-length` could previously cause every
  candidate to be rejected by the byte-length cap and burn the entire time
  budget on a useless search loop. The CLI now applies a two-layer defense:
  - **CLI hard cap**: `--symbols-set` is rejected by clap if it exceeds 128
    characters or 256 bytes. These limits are independent of zxcvbn's
    `MAX_PASSWORD_CHARS`/`MAX_PASSWORD_BYTES` and exist solely as a DoS guard.
  - **Feasibility pre-check**: Before entering the search loop, the assembled
    character set is checked against `MAX_PASSWORD_BYTES` using the lower
    bound `Σ min_utf8(req_set_i) + (length − non_empty_req_count) ×
    min_utf8(all_vec)`. If even this lower bound exceeds the cap, the run
    aborts immediately with the new `GenerationError::InvalidCharset`
    (exit code `2`).

### Added
- `GenerationError::InvalidCharset(String)` variant.
- `validate_charset_feasibility(...)` helper used by both the time-budgeted
  generation flow and the legacy `produce_secure_password` API so that the
  DoS guard applies uniformly to every public entry point.
- `SYMBOLS_SET_MAX_CHARS` / `SYMBOLS_SET_MAX_BYTES` constants documented as
  CLI hard caps for DoS defense.
- New translation key `error_infeasible_charset` for English, Japanese, and
  German bundles.

### Changed
- **Breaking**: `GenerationError` gained a new variant. External callers
  performing exhaustive `match` on this enum must add an arm for
  `InvalidCharset`.
- `exit_code_for_error` now maps `InvalidCharset` to exit code `2`
  (`StrictTargetUnmet` remains `3`).

### Deprecated
- `produce_secure_password` is now `#[deprecated]`. It still runs and now
  benefits from the new feasibility pre-check, but the time-budgeted API
  (`produce_password_within_time` / `generate_password_flow`) is the
  recommended entry point and the legacy function will be removed in a
  future release.
