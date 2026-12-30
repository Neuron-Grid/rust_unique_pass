Language: [English](https://gitlab.com/neuron-grid/rust_unique_pass/-/blob/develop/README/README_eng.md) | [日本語](https://gitlab.com/neuron-grid/rust_unique_pass/-/blob/develop/README/README_jpn.md)

# Rust Unique Pass

This software is designed to generate random strong passwords.<br> Users can
customize the length of their passwords and the special characters they use.<br>
The CLI and library are written in Rust and use Fluent resources for translations.

## Install

Please make sure that the `Rust language` is installed beforehand.<br> If not,
please install it from the [official website](https://www.rust-lang.org/).<br>
If it is already installed, run the following command.<br>

```zsh
cargo install rust_unique_pass
```

## Usage

It is a CLI tool and should be run from the command line.<br> The command name
is `rupass`.

### Command-Line Options

`rupass` provides several command-line options to control password generation.

| Option (Short) | Option (Long) | Description |
| :-- | :-- | :-- |
| `-l` | `--language` | Language for prompts/messages (`eng` default, also `jpn`, `deu`). |
| `-p` | `--password-length` | Password length in Unicode scalar values (15–1024). Required with `--no-prompt`. |
| `-a` | `--all` | Enable all character classes (numbers, uppercase, lowercase, symbols). |
|  | `--no-prompt` | Non-interactive: skip all questions; unspecified classes stay OFF (errors if none chosen). |
| `-n` | `--numbers` / `--no-numbers` | Include / exclude numbers (default OFF). |
| `-u` | `--uppercase` / `--no-uppercase` | Include / exclude uppercase (default OFF). |
| `-w` | `--lowercase` / `--no-lowercase` | Include / exclude lowercase (default OFF). |
| `-s` | `--symbols` / `--no-symbols` | Include / exclude symbols (default OFF; default set `~!@#$%^&*_-+=(){}[]:;<>,.?/`). |
|  | `--symbols-set` | Custom symbols for `--symbols` or `--all` (up to 128 characters and 256 bytes). |
|  | `--ascii-only` | Restrict candidates to ASCII when specified. |
|  | `--exclude-chars CHARS` | Exclude the specified characters (up to 128 characters and 256 bytes). |
|  | `--exclude-ambiguous` | Exclude `0O1Il` from candidates. |
|  | `--min-numbers N` / `--min-uppercase N` | Require at least `N` digits or uppercase letters. |
|  | `--min-lowercase N` / `--min-symbols N` | Require at least `N` lowercase letters or symbols. |
|  | `--max-bytes N` | Set the UTF-8 byte limit, up to 3072. |
|  | `--max-consecutive N` | Limit consecutive repetitions of the same character. |
|  | `--first-class CLASS` / `--last-class CLASS` | Set the first or last character class to `numbers`, `uppercase`, `lowercase`, or `symbols`. |
|  | `--timeout-ms` (`--budget-ms`) | Strength-search budget (10–3,600,000 ms). Default: `150`. *Advanced* |
|  | `--min-score` | Early-stop target zxcvbn score (0–4). Default: `4`. *Advanced* |
|  | `--strict` | Fail (exit 3) if target not reached within budget. *Advanced* |
|  | `--show-strength` | Print the zxcvbn score and log2 estimated guesses in bits on success. |
|  | `--quiet` (`--porcelain`) | Output password only; suppress headings/warnings. *Advanced* |
|  | `--automation` | Non-interactive strict mode. On success, output one password line and send diagnostics to stderr. |
|  | `--output-fd FD` | On Unix, with `--automation`, write the password to an inherited FD numbered 3 or higher. The caller owns the FD. Failures never fall back to stdout. |
|  | `--status-json` | With `--automation`, write a secret-free JSON status line to stderr. |
|  | `--require-no-dump` | Fail if dump exclusion is unsupported. |

**Command Examples:**

- If you specify nothing, all character classes start OFF and the CLI will ask interactively. With `--no-prompt`, you must provide `--password-length` and at least one class flag (e.g., `--numbers` or `--all`), otherwise it errors.
- Passwords contain 15–1024 Unicode scalar values and must fit within 3072 UTF-8 bytes. Control characters, format controls, default-ignorable characters, and line or paragraph separators are rejected.
- Minimum class counts, byte and consecutive-character limits, and first/last character classes are validated before generation. Impossible policies fail immediately. Custom symbols may include alphanumeric characters. A combination is rejected only when a class minimum or first/last class rule overlaps the custom symbols set and would make the result ambiguous. Other character-class options may be combined. With `--all --symbols-set`, the supplied symbols take precedence over the default set.

- Generate a 32-character password including numbers, uppercase, lowercase, and
  symbols:
  ```zsh
  rupass -p 32 -n -u -w -s
  ```
- Generate a password with prompts in Japanese:
  ```zsh
  rupass -l jpn
  ```

### Time-budgeted strength search

- By default, the generator searches up to 150 ms for a candidate that reaches zxcvbn score 4.
- It stops early as soon as the target score is reached. If not reached within the budget, it uses the best candidate and prints a warning to stderr (unless `--strict` or `--quiet`).
- `--show-strength` reports the score and the log2 of estimated guesses in bits. This is not the theoretical entropy of the generator's character set. zxcvbn evaluates up to 100 characters. For longer passwords, output includes both the evaluated and total character counts.
- In `--strict` mode, the program exits with code 3 if the target score is not met within the budget and does not print the password.

### Automation and output

- `--automation` enables `--no-prompt`, `--quiet`, and `--strict`. It suppresses the password if the requested score is missed. `--show-strength` is ignored.
- In normal mode, prompts go to stderr, the password, success report and requested strength result go to stdout, and warnings and errors go to stderr. Automation suppresses prompts and emits a successful password with one trailing line feed. Generation or mandatory protection failures suppress password output.
- `--output-fd` is available on Unix. It accepts a caller-provided writable descriptor numbered 3 or higher, distinct from stdin, stdout, and stderr. The password is written only to that descriptor and stdout remains empty. `rupass` does not close the caller's descriptor. A write or flush failure never falls back to stdout.
- The `--status-json` object contains `success`, `score`, `reached_target`, `evaluated_chars`, `total_chars`, `memory_locked`, `dump_protection`, and `exit_code`. It never contains the password or candidate strings. `dump_protection` is `applied`, `unsupported`, `failed`, or `null`. Unknown fields are `null`. Bytes already written cannot be retracted on an I/O error. Check the process exit status and discard output on failure.

### Rust API and generation

Public generation functions also require `timeout_ms` in 10–3,600,000 and `min_score` in 0–4. The usual path selects required and remaining characters and applies a Fisher–Yates shuffle. When a candidate could exceed the default 3072-byte limit, or minimum counts, endpoints, run limits, or an explicit byte limit are set, each character is selected from choices that leave a feasible suffix. There is no guarantee of uniformity across complete strings. Search makes at least one attempt. The time budget does not interrupt an evaluation in progress. The deprecated `produce_secure_password` also enforces the 3072-byte limit while preserving required character sets and the score-4 requirement.

Both search loops yield to the executor every 32 unsuccessful attempts. Dropping the future cancels the search without leaving a worker running. A single synchronous evaluation can delay cancellation and run past the search budget.

## Security & Scope

- **Threat model**: local CLI usage on a trusted machine. This project focuses on generating strong passwords; it does not protect against attackers with live process memory access or compromised OS.
- **Side-channel notes**: timing-safe helpers are best-effort and their runtime scales with input length. Do not assume strict constant-time guarantees.
- **Randomness**: production paths obtain each requested byte buffer directly from the operating system's cryptographic random source through `getrandom`. The project has no custom pseudorandom generator. Deterministic RNGs are used only in tests.
- **Memory protection**: generation work buffers and the best candidate are zeroized. The final password is stored in protected memory after required OS memory locking succeeds. Linux also requires core dump exclusion. macOS and Windows require OS memory locking. Complete erasure is not guaranteed, including copies outside protected memory made by the OS, allocator, or evaluation library.
- **Core dump exclusion**: required on Linux. The same additional protection is unavailable on macOS and Windows. `--require-no-dump` also fails when this protection is unsupported.
- **Development baseline**: Rust 1.101.0 Stable. The project targets 64-bit Linux, macOS, and Windows.
- **Output lifetime**: after output, protection of the password follows the terminal, pipe, or caller-owned descriptor. `rupass` does not close the output descriptor.
- **Password length**: 15–1024 characters is the required range in current input validation, not a recommendation. The UTF-8 byte limit is 3072 bytes.
- **64-bit targets**: only 64-bit is supported. A build-time guard is enforced; you can override it with `--features allow-32bit` for experimental builds.

### Exit codes

| Code | Meaning |
| :-- | :-- |
| `0` | Success. |
| `1` | No character set selected (`NoCharacterSet`), runtime length or timeout validation error, or another runtime error. |
| `2` | CLI argument parsing error or character-set and policy validation error (`InvalidCharset`), including an empty set after exclusions or infeasible constraints. |
| `3` | Target score not reached with `--strict` or `--automation`. |

### Memory-protection scope

- The CLI and `FlowReport.password` use a `SecureString` for the final value. `SecureMemory` locks dedicated pages and zeroizes the full region on release. If required protection fails, the CLI outputs no candidate.
- The candidate buffers, best candidate, internal random-byte buffers and the legacy `produce_secure_password` result (`Zeroizing<String>`) are wiped on drop. These buffers have no OS locking or dump-exclusion guarantee. A caller supplying a `ByteStream` controls its own buffers.
- Linux also requires core dump exclusion. macOS and Windows do not apply this additional dump protection. `--require-no-dump` fails as unsupported outside Linux.
- `SecureMemory::try_unlock` unlocks memory only when the entire region is already zero. It does not erase data. Writes after unlocking do not cause automatic relocking, and the dump-exclusion state does not change. Full-region zeroization still occurs on drop.
- These controls do not protect copies outside the region made by the OS, allocator, or zxcvbn. Complete erasure of secrets is not guaranteed.

This README describes the current develop branch in the [canonical GitLab repository](https://gitlab.com/neuron-grid/rust_unique_pass). The crates.io package installed by `cargo install rust_unique_pass` may not include unreleased options and changes from develop. The [changelog](https://gitlab.com/neuron-grid/rust_unique_pass/-/blob/develop/CHANGELOG.md) records unreleased changes.

## About Language Settings

- **Languages supported**
  - Japanese language
  - English language
  - German language

For use in languages other than English, specify the language code defined in
`ISO 639-3`.<br> The command can be used in Japanese by making the following
changes.

```
rupass -l jpn
```

### precautions

- Default language setting is English.
- The language can be specified with the `-l` option.
- Password length is constrained by both character count and UTF-8 byte length.
- 32-bit targets are not supported.
  - The `-l` option is not required when using the English language.
  - english use example
  ```zsh
  rupass
  ```

## Request for collaboration.

This project is intended to be multilingual. If you would like to help with
translation, please see [CONTRIBUTING](https://gitlab.com/neuron-grid/rust_unique_pass/-/blob/develop/CONTRIBUTING/English.md).

## License

This software is released under the `Apache License 2.0`.<br> See
[LICENSE](https://gitlab.com/neuron-grid/rust_unique_pass/-/blob/develop/LICENSE) for details.

Copyright © 2023 Neuron Grid. <br> Licensed under the
[Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0).
