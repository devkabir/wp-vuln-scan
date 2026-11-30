# wp-vuln-scan

A fast command-line scanner that finds vulnerable PHP code in WordPress and WooCommerce plugins.

Point it at a plugin folder, a single PHP file, or a plugin `.zip`. It reports SQL injection, XSS, remote code execution, file inclusion, missing nonce/capability checks, unprotected REST routes, and more. Each finding comes with the file, line, offending code, and a suggested fix.

```
wp-vuln-scan v0.1.0 — scanning my-plugin (42 PHP files)

CRITICAL  SQL injection (user input in query)          includes/class-db.php:88
          $wpdb->query( "SELECT * FROM t WHERE id = " . $_GET['id'] );
          → use $wpdb->prepare() with placeholders

HIGH      AJAX handler without nonce check (CSRF)      admin/ajax.php:23
          add_action( 'wp_ajax_save_settings', 'my_save_settings' );
          → call check_ajax_referer() in the handler

Summary: 1 critical, 1 high, 0 medium, 0 low
```

---

## Install

Requires a recent stable [Rust](https://rustup.rs) toolchain.

```bash
cd wp-vuln-scan

# Install the binary into ~/.cargo/bin (on your PATH)
cargo install --path .

# …or just build it
cargo build --release
./target/release/wp-vuln-scan --version
```

---

## Usage

```
wp-vuln-scan [OPTIONS] <PATH>
wp-vuln-scan rules
```

`<PATH>` can be:

| Input | Example | What is scanned |
|---|---|---|
| Plugin folder | `wp-content/plugins/my-plugin` | Every `.php`, `.phtml`, `.inc` file, recursively |
| Plugin zip | `my-plugin-1.2.0.zip` | PHP files inside the zip, read in memory (nothing is extracted to disk) |
| Single file | `includes/class-db.php` | That file only |

### Options

| Option | Default | Description |
|---|---|---|
| `--severity <level>` | `low` | Only report findings at or above this level: `low`, `medium`, `high`, `critical` |
| `--format <fmt>` | `text` | `text` for humans, `json` for scripts and CI |
| `--fail-on <level>` | off | Exit with code `1` if any reported finding is at or above this level |
| `--include-vendor` | off | Also scan folders that are skipped by default (see below) |
| `-h`, `--help` | | Show help |
| `-V`, `--version` | | Show version |

### Examples

```bash
# Scan a plugin folder
wp-vuln-scan wp-content/plugins/my-plugin

# Scan a release zip before shipping it
wp-vuln-scan zips/my-plugin-1.2.0.zip

# Only show high and critical issues
wp-vuln-scan ./my-plugin --severity high

# Machine-readable output
wp-vuln-scan ./my-plugin --format json > report.json

# Fail a CI job if anything medium or worse is found
wp-vuln-scan ./my-plugin --fail-on medium

# Combine: report only high+, fail on critical
wp-vuln-scan ./my-plugin --severity high --fail-on critical

# List every built-in rule
wp-vuln-scan rules
```

---

## What it checks

Run `wp-vuln-scan rules` for the current list.

### Line rules

These match dangerous code on a single line.

| Severity | Rule | Detects |
|---|---|---|
| CRITICAL | `sqli-input` | `$wpdb->query/get_*()` with `$_GET`/`$_POST`/etc. in the query, not wrapped in `prepare()` |
| CRITICAL | `rce-input` | `eval`, `system`, `exec`, `shell_exec`, `passthru`, `popen`, `proc_open`, `assert`, `call_user_func` with user input |
| CRITICAL | `unserialize-input` | `unserialize()` / `maybe_unserialize()` on user input (PHP object injection) |
| CRITICAL | `lfi` | `include`/`require` built from user input |
| HIGH | `sqli-concat` | SQL string built by interpolating or concatenating variables |
| HIGH | `xss-echo` | `echo`/`print`/`printf` of user input without `esc_*()`, `wp_kses*()`, `intval()`, `absint()`, or `sanitize_*()` |
| HIGH | `eval` | Any use of `eval()` |
| HIGH | `file-op-input` | `file_get_contents`, `file_put_contents`, `fopen`, `readfile`, `unlink`, `copy`, `rename`, `wp_delete_file` with user input (path traversal) |
| HIGH | `extract-input` | `extract()` on user input |
| MEDIUM | `shell-exec` | Any shell execution function |
| MEDIUM | `open-redirect` | `wp_redirect()` or `header('Location: …')` with user input (use `wp_safe_redirect()`) |
| MEDIUM | `raw-upload` | `move_uploaded_file()` instead of `wp_handle_upload()` |
| MEDIUM | `rest-public` | REST route with `'permission_callback' => '__return_true'` |
| MEDIUM | `sslverify-off` | `'sslverify' => false` or `CURLOPT_SSL_VERIFYPEER` disabled |

"User input" means `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`, and the attacker-controlled `$_SERVER` keys (`HTTP_*`, `REQUEST_URI`, `QUERY_STRING`).

### Context rules

These look beyond a single line.

| Severity | Rule | Detects |
|---|---|---|
| HIGH | `ajax-no-nonce` | `wp_ajax_*` handler where neither the registering file nor the file defining the handler calls `check_ajax_referer()` / `wp_verify_nonce()` / `check_admin_referer()` |
| HIGH | `rest-no-permission` | `register_rest_route()` call with no `permission_callback` |
| MEDIUM | `ajax-no-cap` | `wp_ajax_*` handler with no `current_user_can()` in the handler's file |
| MEDIUM | `form-no-nonce` | File reads `$_POST[...]` but never verifies a nonce (reported once per file) |
| LOW | `ajax-nopriv` | `wp_ajax_nopriv_*` handler; reachable by logged-out visitors, confirm it is intended |

For AJAX hooks, the scanner takes the handler name (the last quoted name on the `add_action` line, e.g. `'handle_connect'` in `array( AiConnect::class, 'handle_connect' )`). It then finds the file that defines `function handle_connect(` and checks that whole file. A handler that delegates to a helper like `self::verify()` in the same class still counts as protected.

---

## Ignoring findings

Put `wp-vuln-scan-ignore` in a comment on the line to silence every rule for that line:

```php
$wpdb->query( "DROP TABLE IF EXISTS {$table}" ); // wp-vuln-scan-ignore -- table name is internal
```

Leave a short reason after the marker so reviewers know why it is safe.

Code inside `//`, `#`, and `/* … */` comments is ignored automatically.

### Skipped folders

These folders are skipped by default because they usually hold third-party or test code:

```
vendor/   node_modules/   .git/   tests/   test/
```

Pass `--include-vendor` to scan them too.

---

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan finished, and nothing matched `--fail-on` (or `--fail-on` was not set) |
| `1` | At least one reported finding is at or above `--fail-on` |
| `2` | Usage error: path not found, unreadable zip, or no path given |

`--fail-on` only counts findings that survive the `--severity` filter. With `--severity critical --fail-on medium`, only critical findings can fail the run.

---

## JSON output

`--format json` prints an array of findings, sorted by severity (highest first), then file, then line:

```json
[
  {
    "rule": "sqli-input",
    "title": "SQL injection (user input in query)",
    "severity": "critical",
    "file": "includes/class-db.php",
    "line": 88,
    "code": "$wpdb->query( \"SELECT * FROM t WHERE id = \" . $_GET['id'] );",
    "fix": "use $wpdb->prepare() with placeholders"
  }
]
```

An empty array `[]` means no findings. File paths are relative to the scanned folder, or to the zip root.

Quick summaries with `jq`:

```bash
# Count by severity
wp-vuln-scan ./my-plugin --format json | jq 'group_by(.severity) | map({(.[0].severity): length}) | add'

# Only critical findings, as file:line
wp-vuln-scan ./my-plugin --format json | jq -r '.[] | select(.severity=="critical") | "\(.file):\(.line)"'
```

---

## Use in CI

### GitHub Actions

```yaml
name: security-scan
on: [push, pull_request]

jobs:
  wp-vuln-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - name: Install wp-vuln-scan
        run: cargo install --path wp-vuln-scan
      - name: Scan plugin
        run: wp-vuln-scan wp-content/plugins/my-plugin --severity medium --fail-on high
```

### Pre-release check for a zip

```bash
#!/usr/bin/env bash
set -e
zip="zips/my-plugin-$(cat VERSION).zip"
wp-vuln-scan "$zip" --fail-on high || { echo "Fix security findings before release"; exit 1; }
```

### Git pre-commit hook

```bash
# .git/hooks/pre-commit
wp-vuln-scan wp-content/plugins/my-plugin --severity high --fail-on high
```

---

## Colors

Text output is colored when writing to a terminal. Colors turn off automatically when output is piped or redirected, or when `NO_COLOR` is set:

```bash
NO_COLOR=1 wp-vuln-scan ./my-plugin > report.txt
```

---

## Limitations

`wp-vuln-scan` is a fast pattern-based scanner, not a full static analyzer. Use it as a first line of defense, not a replacement for code review.

On the bundled test fixtures it currently catches **6 of 25** known vulnerability patterns and produces **5 false positives** on 12 safe patterns. Known gaps:

- **No data-flow tracking.** `$id = $_GET['id'];` followed by `$wpdb->query("… $id")` on a later line is only caught by the generic `sqli-concat` rule. For XSS, RCE, unserialize, include, and file operations, two-step flows are missed.
- **Single-line matching.** A sink call whose arguments span several lines may be missed.
- **Limited input sources.** `WP_REST_Request::get_param()` and custom request wrappers are not recognized as user input.
- **Sanitizers are not checked for context.** `sanitize_text_field()` does not make a value SQL-safe, and `esc_html()` inside an `href` is the wrong escaper, but neither is flagged.
- **String contents are not stripped.** Text like `'do not call eval()'` inside a string can trigger a finding.
- **Interpolated table names** (`"DROP TABLE $table"` where `$table` comes from `$wpdb->prefix`) are flagged by `sqli-concat`. Suppress these with `wp-vuln-scan-ignore` once you have confirmed they are safe.
- **Not yet covered:** `<?= ?>` short echo, `update_option()` / `update_user_meta()` with user-controlled keys, SSRF via `wp_remote_*`, `admin_init` without capability checks, ignored `wp_verify_nonce()` results, loose `==` token comparisons, weak randomness, and hardcoded secrets.
- **Bundled SDKs** that are not under `vendor/` (for example `freemius/`) are scanned, which adds noise.

---

## Development

```bash
cargo test                 # unit tests
cargo build --release      # optimized binary in target/release/
```

### Project layout

```
wp-vuln-scan/
├── Cargo.toml
├── src/
│   ├── main.rs          # CLI, file/zip collection, output, exit codes
│   └── rules.rs         # rule definitions and the scanner
└── tests/fixtures/
    ├── vuln-plugin/     # 25 known-vulnerable patterns (V01–V25); measures detection
    └── safe-plugin/     # 12 safe patterns (S01–S12); measures false positives
```

### Adding a line rule

Add an entry to `LINE_RULES` in `src/rules.rs`:

```rust
LineRule {
    id: "my-rule",
    title: "Short human-readable title",
    severity: Severity::High,
    // `INPUT` is replaced with the user-input superglobal pattern
    pattern: r"\bdangerous_fn\s*\(.*INPUT",
    // optional: skip the line if this also matches (e.g. it is already escaped)
    unless: Some(r"\besc_html\s*\("),
    fix: "what the developer should do instead",
},
```

Then add a vulnerable case to `tests/fixtures/vuln-plugin/vuln.php` and a safe case to `tests/fixtures/safe-plugin/safe.php`. Re-run the scanner on both folders to confirm the new rule catches the one and stays quiet on the other.
