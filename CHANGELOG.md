# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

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
