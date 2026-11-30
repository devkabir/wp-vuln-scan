mod rules;

use clap::{Parser, Subcommand, ValueEnum};
use rules::{Finding, Severity};
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "wp-vuln-scan", version, about = "Scan WordPress/WooCommerce plugins for vulnerable PHP code")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,

    /// Plugin folder, PHP file, or plugin .zip
    path: Option<PathBuf>,

    /// Minimum severity to report
    #[arg(long, value_enum, default_value = "low")]
    severity: Severity,

    /// Output format
    #[arg(long, value_enum, default_value = "text")]
    format: Format,

    /// Exit with code 1 if any finding is at or above this severity
    #[arg(long, value_enum)]
    fail_on: Option<Severity>,

    /// Also scan vendor/ and node_modules/
    #[arg(long)]
    include_vendor: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// List built-in rules
    Rules,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
}

const SKIP_DIRS: &[&str] = &["vendor", "node_modules", ".git", "tests", "test"];

fn main() -> ExitCode {
    let cli = Cli::parse();

    if let Some(Cmd::Rules) = cli.cmd {
        print_rules();
        return ExitCode::SUCCESS;
    }

    let Some(path) = cli.path.as_ref() else {
        eprintln!("error: give a plugin folder, PHP file, or .zip (see --help)");
        return ExitCode::from(2);
    };

    let files = match collect(path, cli.include_vendor) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    let mut findings: Vec<Finding> = files
        .iter()
        .flat_map(|(name, src)| rules::scan_source(name, src, &files))
        .filter(|f| f.severity >= cli.severity)
        .collect();
    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.file.cmp(&b.file)).then(a.line.cmp(&b.line)));

    let name = path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    match cli.format {
        Format::Json => println!("{}", serde_json::to_string_pretty(&findings).unwrap()),
        Format::Text => print_text(&name, files.len(), &findings),
    }

    match cli.fail_on {
        Some(level) if findings.iter().any(|f| f.severity >= level) => ExitCode::from(1),
        _ => ExitCode::SUCCESS,
    }
}

/// Returns (display path, source) for every PHP file.
fn collect(path: &Path, include_vendor: bool) -> Result<Vec<(String, String)>, String> {
    if !path.exists() {
        return Err(format!("{} not found", path.display()));
    }
    let is_php = |p: &str| p.ends_with(".php") || p.ends_with(".phtml") || p.ends_with(".inc");
    let skipped = |p: &str| !include_vendor && p.split('/').any(|seg| SKIP_DIRS.contains(&seg));

    if path.extension().is_some_and(|e| e == "zip") {
        let f = std::fs::File::open(path).map_err(|e| e.to_string())?;
        let mut zip = zip::ZipArchive::new(f).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for i in 0..zip.len() {
            let mut entry = zip.by_index(i).map_err(|e| e.to_string())?;
            let name = entry.name().to_string();
            if entry.is_dir() || !is_php(&name) || skipped(&name) {
                continue;
            }
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf).map_err(|e| e.to_string())?;
            out.push((name, String::from_utf8_lossy(&buf).into_owned()));
        }
        return Ok(out);
    }

    if path.is_file() {
        let src = std::fs::read(path).map_err(|e| e.to_string())?;
        return Ok(vec![(path.display().to_string(), String::from_utf8_lossy(&src).into_owned())]);
    }

    let mut out = Vec::new();
    for entry in walkdir::WalkDir::new(path).into_iter().filter_map(Result::ok) {
        let rel = entry.path().strip_prefix(path).unwrap_or(entry.path()).to_string_lossy().replace('\\', "/");
        if !entry.file_type().is_file() || !is_php(&rel) || skipped(&rel) {
            continue;
        }
        if let Ok(src) = std::fs::read(entry.path()) {
            out.push((rel, String::from_utf8_lossy(&src).into_owned()));
        }
    }
    out.sort();
    Ok(out)
}

fn print_text(name: &str, file_count: usize, findings: &[Finding]) {
    let color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let paint = |code: &str, s: &str| if color { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() };

    println!(
        "{} v{} — scanning {} ({} PHP files)\n",
        paint("1", "wp-vuln-scan"),
        env!("CARGO_PKG_VERSION"),
        name,
        file_count
    );

    for f in findings {
        let c = match f.severity {
            Severity::Critical => "1;31",
            Severity::High => "31",
            Severity::Medium => "33",
            Severity::Low => "36",
        };
        println!("{}  {:<44} {}", paint(c, &format!("{:<8}", f.severity.label())), f.title, paint("2", &format!("{}:{}", f.file, f.line)));
        println!("          {}", f.code);
        println!("          {} {}\n", paint("32", "→"), f.fix);
    }

    let count = |s| findings.iter().filter(|f| f.severity == s).count();
    if findings.is_empty() {
        println!("{}", paint("32", "No issues found."));
    } else {
        println!(
            "Summary: {} critical, {} high, {} medium, {} low",
            count(Severity::Critical),
            count(Severity::High),
            count(Severity::Medium),
            count(Severity::Low)
        );
    }
}

fn print_rules() {
    for r in rules::LINE_RULES {
        println!("{:<9} {:<20} {}", r.severity.label(), r.id, r.title);
    }
    for (id, title, sev, _) in rules::FILE_RULES {
        println!("{:<9} {:<20} {}", sev.label(), id, title);
    }
    println!("\nSuppress a line with a `// wp-vuln-scan-ignore` comment.");
}
