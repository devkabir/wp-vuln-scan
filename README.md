# wp-vuln-scan

wp-vuln-scan finds vulnerable PHP code in WordPress plugins by matching regex patterns. It scans a folder, one PHP file, or a plugin `.zip`.

```bash
CRITICAL  SQL injection (user input in query)          includes/class-db.php:88
          $wpdb->query( "SELECT * FROM t WHERE id = " . $_GET['id'] );
          → use $wpdb->prepare() with placeholders
```

## Install

```bash
cargo install --path .
```

## Usage

```bash
wp-vuln-scan <PATH> [--severity low|medium|high|critical] [--format text|json] [--fail-on <level>] [--include-vendor]
wp-vuln-scan rules
```

- `--severity <level>` hides findings below this level. The default is `low`.
- `--fail-on <level>` makes the scanner exit with code `1` if a shown finding is at or above this level. Findings hidden by `--severity` do not count.
- `--include-vendor` also scans `vendor/`, `node_modules/`, `.git/`, `tests/` and `test/`.
- The scanner exits with code `0` when nothing hits `--fail-on`, and with code `2` when no path is given or the path cannot be read.
- `--format json` prints an array of `{rule, title, severity, file, line, code, fix}` objects. The scanner sorts them by severity, then file, then line.
- Text output uses color only when it goes to a terminal and `NO_COLOR` is not set.

## Development

```bash
git config user.name "Kabir Khyrul"                           
git config user.email dev.kabir01@gmail.com
cargo test
```

```bash
wp-vuln-scan/
├── Cargo.toml
├── src/
│   ├── main.rs            # CLI flags, file and zip collection, text and JSON output, exit codes
│   ├── rules.rs           # Severity, Finding, and scan_source(), which runs both rule sets
│   └── rules/
│       ├── line.rs        # LINE_RULES regexes and the per-line scan
│       ├── file.rs        # FILE_RULES, the AJAX, REST and POST checks that look across lines
│       ├── body.rs        # finds a function or closure body by matching braces
│       ├── comments.rs    # strips // # /* */ comments before the line rules run
│       └── tests.rs       # unit tests for scan_source()
└── tests/fixtures/
    ├── vuln-plugin/vuln.php   # 25 vulnerable patterns, to measure detection
    └── safe-plugin/safe.php   # 12 safe patterns, to measure false positives
```

To add a rule, add a `LineRule` entry to `LINE_RULES`. The word `INPUT` in `pattern` expands to the user-input pattern. Then add one vulnerable case and one safe case to the fixtures.
