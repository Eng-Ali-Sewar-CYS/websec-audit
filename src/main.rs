//! websec-audit - HTTP security header auditor with grading.
//!
//! For authorized testing and education only: only audit sites you own or
//! have permission to assess.

mod checks;

use clap::Parser;
use reqwest::blocking::Client;
use reqwest::header::HeaderMap;
use serde::Serialize;
use std::time::Duration;
use url::Url;

use checks::{Finding, Report, Status};

#[derive(Parser, Debug)]
#[command(
    name = "websec-audit",
    version,
    about = "Audit HTTP security headers, cookies and TLS configuration and grade the result (A-F)"
)]
struct Cli {
    /// URL to audit (https:// is assumed when no scheme is given)
    url: String,

    /// Request timeout in seconds
    #[arg(short, long, default_value_t = 10)]
    timeout: u64,

    /// Machine-readable JSON output
    #[arg(long)]
    json: bool,

    /// Probe well-known sensitive paths (/.git/config, /.env, /server-status, ...)
    #[arg(long)]
    deep: bool,

    /// Ignore invalid TLS certificates
    #[arg(long)]
    insecure: bool,

    /// Do not follow redirects
    #[arg(long)]
    no_redirect: bool,
}

#[derive(Serialize)]
struct DeepFinding {
    path: String,
    status: u16,
    verdict: String,
    detail: String,
}

#[derive(Serialize)]
struct JsonReport {
    url: String,
    final_url: String,
    http_status: u16,
    score: u32,
    grade: String,
    findings: Vec<Finding>,
    deep: Vec<DeepFinding>,
}

fn main() {
    let cli = Cli::parse();

    let url = match normalize_url(&cli.url) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("error: invalid url: {e}");
            std::process::exit(2);
        }
    };

    let redirect_policy = if cli.no_redirect {
        reqwest::redirect::Policy::none()
    } else {
        reqwest::redirect::Policy::limited(5)
    };

    let client = Client::builder()
        .timeout(Duration::from_secs(cli.timeout))
        .user_agent(concat!("websec-audit/", env!("CARGO_PKG_VERSION")))
        .danger_accept_invalid_certs(cli.insecure)
        .redirect(redirect_policy)
        .build()
        .expect("http client");

    let resp = match client.get(url.as_str()).send() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: request failed: {e}");
            std::process::exit(1);
        }
    };

    let status = resp.status().as_u16();
    let response_url = resp.url().clone();
    let final_url = response_url.to_string();
    let headers = resp.headers().clone();
    let body = resp.text().unwrap_or_default().to_lowercase();

    let mut report = Report::new();
    // Assess the response actually received, including the effects of redirects.
    audit_transport(&client, &response_url, &headers, &mut report);
    audit_headers(&headers, &mut report);
    audit_cookies(&headers, &mut report);
    audit_content(&body, &final_url, &mut report);

    let deep = if cli.deep {
        deep_probe(&client, &url)
    } else {
        Vec::new()
    };

    let score = report.score();
    let grade = report.grade().to_string();

    if cli.json {
        let out = JsonReport {
            url: url.to_string(),
            final_url,
            http_status: status,
            score,
            grade,
            findings: report.findings,
            deep,
        };
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
        return;
    }

    print_text(&url, &final_url, status, &headers, &report, &deep);
}

fn normalize_url(raw: &str) -> Result<Url, String> {
    let candidate = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("https://{raw}")
    };
    let u = Url::parse(&candidate).map_err(|e| e.to_string())?;
    if u.scheme() != "http" && u.scheme() != "https" {
        return Err(format!("unsupported scheme: {}", u.scheme()));
    }
    Ok(u)
}

fn hget(h: &HeaderMap, name: &str) -> Option<String> {
    h.get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
}

fn audit_transport(client: &Client, url: &Url, headers: &HeaderMap, report: &mut Report) {
    let https = url.scheme() == "https";

    if https {
        report.push(Finding::new(
            "https",
            "Transport security",
            Status::Pass,
            10,
            10,
            "Traffic is served over HTTPS".into(),
            "",
        ));
    } else {
        // Does the HTTP host upgrade to HTTPS when asked?
        let mut upgrade = String::new();
        if let Ok(https_url) = Url::parse(&url.as_str().replacen("http://", "https://", 1)) {
            let mut probe = client.get(https_url.as_str());
            if let Some(host) = https_url.host_str() {
                probe = probe.header("Host", host);
            }
            match probe.send() {
                Ok(r) if r.status().as_u16() < 400 => {
                    upgrade = format!("HTTPS reachable (status {})", r.status().as_u16());
                }
                Ok(r) => upgrade = format!("HTTPS answered with {}", r.status().as_u16()),
                Err(_) => upgrade = "HTTPS not reachable".into(),
            }
        }
        report.push(Finding::new(
            "https",
            "Transport security",
            Status::Fail,
            0,
            10,
            format!("Page served over plain HTTP. {upgrade}"),
            "Serve everything over HTTPS and redirect HTTP to HTTPS (HSTS).",
        ));
    }

    // Browsers ignore HSTS received over plain HTTP.
    if !https {
        let detail = if hget(headers, "strict-transport-security").is_some() {
            "HSTS header received over HTTP and ignored by browsers"
        } else {
            "HSTS is only effective on HTTPS responses"
        };
        report.push(Finding::new(
            "hsts",
            "Strict-Transport-Security",
            Status::Info,
            0,
            0,
            detail.into(),
            "Serve HTTPS before enabling HSTS.",
        ));
        return;
    }

    // HSTS on the final HTTPS response.
    match hget(headers, "strict-transport-security") {
        Some(v) => {
            let lower = v.to_lowercase();
            let max_age = lower
                .split(';')
                .find_map(|p| p.trim().strip_prefix("max-age="))
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(0);
            if max_age >= 15_552_000 {
                report.push(Finding::new(
                    "hsts",
                    "Strict-Transport-Security",
                    Status::Pass,
                    10,
                    10,
                    format!("HSTS enabled: {v}"),
                    "",
                ));
            } else {
                report.push(Finding::new(
                    "hsts",
                    "Strict-Transport-Security",
                    Status::Warn,
                    5,
                    10,
                    format!("HSTS present but max-age too short ({}s): {v}", max_age),
                    "Use max-age=31536000; includeSubDomains.",
                ));
            }
        }
        None => report.push(Finding::new(
            "hsts",
            "Strict-Transport-Security",
            Status::Fail,
            0,
            10,
            "HSTS header missing".into(),
            "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
        )),
    }
}

fn audit_headers(headers: &HeaderMap, report: &mut Report) {
    // CSP
    match hget(headers, "content-security-policy") {
        Some(v) => {
            let l = v.to_lowercase();
            if l.contains("unsafe-inline") || l.contains("unsafe-eval") {
                report.push(Finding::new(
                    "csp",
                    "Content-Security-Policy",
                    Status::Warn,
                    7,
                    15,
                    "CSP present but allows unsafe-inline / unsafe-eval".into(),
                    "Remove unsafe-inline/unsafe-eval and use nonces or hashes.",
                ));
            } else {
                report.push(Finding::new(
                    "csp",
                    "Content-Security-Policy",
                    Status::Pass,
                    15,
                    15,
                    "CSP present and does not allow unsafe-inline/unsafe-eval".into(),
                    "",
                ));
            }
        }
        None => report.push(Finding::new(
            "csp",
            "Content-Security-Policy",
            Status::Fail,
            0,
            15,
            "No CSP header".into(),
            "Start with: Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'",
        )),
    }

    // Clickjacking
    let xfo = hget(headers, "x-frame-options");
    let csp_frame = hget(headers, "content-security-policy")
        .map(|v| v.to_lowercase().contains("frame-ancestors"))
        .unwrap_or(false);
    if csp_frame || matches!(xfo.as_deref(), Some("DENY") | Some("SAMEORIGIN")) {
        report.push(Finding::new(
            "frame",
            "Clickjacking protection",
            Status::Pass,
            10,
            10,
            if csp_frame {
                "frame-ancestors set in CSP".into()
            } else {
                format!("X-Frame-Options: {}", xfo.unwrap_or_default())
            },
            "",
        ));
    } else {
        report.push(Finding::new(
            "frame",
            "Clickjacking protection",
            Status::Fail,
            0,
            10,
            "Neither X-Frame-Options nor CSP frame-ancestors found".into(),
            "Add X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
        ));
    }

    // nosniff
    let xcto = hget(headers, "x-content-type-options").unwrap_or_default().to_lowercase();
    if xcto == "nosniff" {
        report.push(Finding::new(
            "nosniff",
            "X-Content-Type-Options",
            Status::Pass,
            8,
            8,
            "nosniff is set".into(),
            "",
        ));
    } else {
        report.push(Finding::new(
            "nosniff",
            "X-Content-Type-Options",
            Status::Fail,
            0,
            8,
            "Missing nosniff (MIME sniffing attacks possible)".into(),
            "Add: X-Content-Type-Options: nosniff",
        ));
    }

    // Referrer-Policy
    match hget(headers, "referrer-policy") {
        Some(v) => report.push(Finding::new(
            "referrer",
            "Referrer-Policy",
            Status::Pass,
            7,
            7,
            format!("Referrer-Policy: {v}"),
            "",
        )),
        None => report.push(Finding::new(
            "referrer",
            "Referrer-Policy",
            Status::Fail,
            0,
            7,
            "Referrer-Policy missing".into(),
            "Add: Referrer-Policy: strict-origin-when-cross-origin",
        )),
    }

    // Permissions-Policy
    match hget(headers, "permissions-policy") {
        Some(v) => report.push(Finding::new(
            "permissions",
            "Permissions-Policy",
            Status::Pass,
            5,
            5,
            format!("Permissions-Policy: {}", short(&v, 60)),
            "",
        )),
        None => report.push(Finding::new(
            "permissions",
            "Permissions-Policy",
            Status::Warn,
            0,
            5,
            "Permissions-Policy missing (camera/mic/geolocation not restricted)".into(),
            "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()",
        )),
    }

    // Information leakage
    let server = hget(headers, "server");
    let powered = hget(headers, "x-powered-by");
    match (&powered, &server) {
        (Some(p), _) => report.push(Finding::new(
            "leak",
            "Server information leakage",
            Status::Fail,
            0,
            8,
            format!("X-Powered-By leaked: {p}"),
            "Remove the X-Powered-By header.",
        )),
        (None, Some(s)) if s.chars().any(|c| c.is_ascii_digit()) => report.push(Finding::new(
            "leak",
            "Server information leakage",
            Status::Warn,
            4,
            8,
            format!("Server header discloses version: {s}"),
            "Set Server to a generic value or hide it on the reverse proxy.",
        )),
        (None, Some(_)) => report.push(Finding::new(
            "leak",
            "Server information leakage",
            Status::Pass,
            8,
            8,
            "No version disclosure in Server / X-Powered-By".into(),
            "",
        )),
        (None, None) => report.push(Finding::new(
            "leak",
            "Server information leakage",
            Status::Pass,
            8,
            8,
            "No Server / X-Powered-By headers".into(),
            "",
        )),
    }
}

fn audit_cookies(headers: &HeaderMap, report: &mut Report) {
    let cookies: Vec<String> = headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok().map(|s| s.to_string()))
        .collect();

    if cookies.is_empty() {
        report.push(Finding::new(
            "cookies",
            "Cookie flags",
            Status::Info,
            10,
            10,
            "No Set-Cookie headers in this response".into(),
            "",
        ));
        return;
    }

    let mut bad = Vec::new();
    let total = cookies.len() as u32;
    let mut good = 0u32;

    for c in &cookies {
        let name = c.split('=').next().unwrap_or("?").trim().to_string();
        let lower = c.to_lowercase();
        let mut missing = Vec::new();
        if !lower.contains("secure") {
            missing.push("Secure");
        }
        if !lower.contains("httponly") {
            missing.push("HttpOnly");
        }
        if !lower.contains("samesite") {
            missing.push("SameSite");
        }
        if missing.is_empty() {
            good += 1;
        } else {
            bad.push(format!("{name}: missing {}", missing.join(", ")));
        }
    }

    let score = (10 * good + total / 2) / total;
    if bad.is_empty() {
        report.push(Finding::new(
            "cookies",
            "Cookie flags",
            Status::Pass,
            10,
            10,
            format!("All {total} cookie(s) set Secure, HttpOnly and SameSite"),
            "",
        ));
    } else {
        report.push(Finding::new(
            "cookies",
            "Cookie flags",
            if good == 0 { Status::Fail } else { Status::Warn },
            score,
            10,
            bad.join("; "),
            "Add Secure; HttpOnly; SameSite=Lax (or Strict) to every session cookie.",
        ));
    }
}

fn audit_content(body: &str, final_url: &str, report: &mut Report) {
    let https = final_url.starts_with("https://");

    // Mixed content
    if https {
        let mixed = body.matches("src=\"http://").count()
            + body.matches("src='http://").count()
            + body.matches("href=\"http://").count()
            + body.matches("href='http://").count();
        if mixed == 0 {
            report.push(Finding::new(
                "mixed",
                "Mixed content",
                Status::Pass,
                7,
                7,
                "No http:// resources found in the HTML".into(),
                "",
            ));
        } else {
            report.push(Finding::new(
                "mixed",
                "Mixed content",
                Status::Fail,
                0,
                7,
                format!("{mixed} resource link(s) use http:// on an https page"),
                "Load every script/style/image over https:// or relative URLs.",
            ));
        }
    } else {
        report.push(Finding::new(
            "mixed",
            "Mixed content",
            Status::Info,
            0,
            0,
            "Page is not https - mixed content check skipped".into(),
            "",
        ));
    }

    // Form actions + target=_blank
    let mut issues = Vec::new();
    let mut score = 10u32;
    if https && body.contains("<form") && body.contains("action=\"http://") {
        issues.push("form posts over http://".to_string());
        score = score.saturating_sub(6);
    }
    let blanks = body.matches("target=\"_blank\"").count() + body.matches("target='_blank'").count();
    let noopener = body.matches("noopener").count() + body.matches("noreferrer").count();
    if blanks > noopener {
        issues.push(format!(
            "{} target=_blank link(s) without rel=noopener",
            blanks.saturating_sub(noopener)
        ));
        score = score.saturating_sub(4);
    }

    if issues.is_empty() {
        report.push(Finding::new(
            "dom",
            "DOM link hygiene",
            Status::Pass,
            10,
            10,
            "No insecure form actions or unprotected target=_blank links".into(),
            "",
        ));
    } else {
        report.push(Finding::new(
            "dom",
            "DOM link hygiene",
            Status::Warn,
            score,
            10,
            issues.join("; "),
            "Use rel=\"noopener noreferrer\" on target=_blank links and https form actions.",
        ));
    }
}

fn deep_probe(client: &Client, base: &Url) -> Vec<DeepFinding> {
    let mut out = Vec::new();
    let targets: [(&str, &str); 5] = [
        ("/.git/config", "git"),
        ("/.env", "env"),
        ("/server-status", "serverstatus"),
        ("/robots.txt", "robots"),
        ("/.well-known/security.txt", "securitytxt"),
    ];

    for (path, kind) in targets {
        let Ok(url) = base.join(path) else { continue };
        let resp = match client.get(url.as_str()).send() {
            Ok(r) => r,
            Err(_) => continue,
        };
        let code = resp.status().as_u16();
        let body = resp.text().unwrap_or_default().to_lowercase();

        let (verdict, detail) = match kind {
            "git" => {
                if code == 200 && body.contains("[core]") {
                    ("EXPOSED", "git repository config is publicly readable".to_string())
                } else {
                    ("ok", format!("status {code}"))
                }
            }
            "env" => {
                if code == 200 && body.contains('=') && (body.contains("key") || body.contains("secret") || body.contains("pass")) {
                    ("EXPOSED", ".env file is publicly readable".to_string())
                } else {
                    ("ok", format!("status {code}"))
                }
            }
            "serverstatus" => {
                if code == 200 && (body.contains("server status") || body.contains("apache")) {
                    ("EXPOSED", "server-status page is public".to_string())
                } else {
                    ("ok", format!("status {code}"))
                }
            }
            "robots" => {
                if code == 200 {
                    let n = body.lines().filter(|l| l.trim_start().starts_with("disallow")).count();
                    ("info", format!("robots.txt present, {n} Disallow rule(s)"))
                } else {
                    ("ok", format!("status {code}"))
                }
            }
            _ => {
                if code == 200 {
                    ("info", "security.txt present".to_string())
                } else {
                    ("ok", format!("status {code}"))
                }
            }
        };

        out.push(DeepFinding {
            path: path.to_string(),
            status: code,
            verdict: verdict.to_string(),
            detail,
        });
    }
    out
}

fn print_text(
    url: &Url,
    final_url: &str,
    status: u16,
    headers: &HeaderMap,
    report: &Report,
    deep: &[DeepFinding],
) {
    println!("websec-audit {}", env!("CARGO_PKG_VERSION"));
    println!("Target     : {url}");
    println!("Final URL  : {final_url}");
    println!("Status     : {status}");
    println!("Server     : {}", hget(headers, "server").unwrap_or_else(|| "-".into()));
    println!();
    println!("{:<7} {:<8} {:<28} {}", "STATUS", "SCORE", "CHECK", "DETAIL");
    println!("{}", "-".repeat(90));
    for f in &report.findings {
        let status = match f.status {
            Status::Pass => "PASS",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
            Status::Info => "INFO",
        };
        println!(
            "{:<7} {:<8} {:<28} {}",
            status,
            format!("{}/{}", f.score, f.max),
            f.title,
            short(&f.detail, 70)
        );
    }
    println!("{}", "-".repeat(90));
    println!("Score      : {}/100   Grade: {}", report.score(), report.grade());

    let fixes: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| !f.fix.is_empty() && f.status != Status::Pass)
        .collect();
    if !fixes.is_empty() {
        println!();
        println!("Fixes");
        for f in fixes {
            println!(" - [{}] {}", f.title, f.fix);
        }
    }

    if !deep.is_empty() {
        println!();
        println!("Deep probes");
        for d in deep {
            println!(" {:<8} {:<30} {} - {}", d.status, d.path, d.verdict, d.detail);
        }
    }
}

fn short(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push_str("...");
        out
    }
}
