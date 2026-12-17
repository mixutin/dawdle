use dawdle_core::PrivacyPolicy;
use dawdle_filter::{AllowList, Filter};
use dawdle_net::Fetcher;

const FETCH_USAGE: &str = "usage: dawdle --fetch <https-url> [--filter-list <file>]...";

/// Fetched content is untrusted: drop control characters so a page cannot inject terminal escapes.
fn sanitize(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect()
}

fn fetch(policy: &PrivacyPolicy, url: &str, rules: &str) -> Result<(), Box<dyn std::error::Error>> {
    let filter = Filter::from_policy(policy, rules, AllowList::new());
    let fetcher = Fetcher::with_filter(policy, filter)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let page = rt.block_on(fetcher.fetch(url))?;
    eprintln!(
        "{} {} ({})",
        page.status,
        sanitize(&page.final_url),
        sanitize(page.content_type.as_deref().unwrap_or("unknown type"))
    );
    println!("{}", sanitize(&String::from_utf8_lossy(&page.body)));
    Ok(())
}

/// Value following `flag` in `args`, if present.
fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let i = args.iter().position(|a| a == flag)?;
    args.get(i + 1).map(String::as_str)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut policy = PrivacyPolicy::default();
    if let Some(path) = flag_value(&args, "--config") {
        match dawdle_core::Config::load(path) {
            Ok(c) => {
                for w in c.loosened() {
                    eprintln!("warning: loosened: {w}");
                }
                policy = c.policy_for(flag_value(&args, "--site").unwrap_or(""));
            }
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
    }
    if let Err(e) = policy.validate() {
        eprintln!("invalid policy: {e}");
        std::process::exit(1);
    }

    match args.first().map(String::as_str) {
        Some("--print-policy") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&policy).expect("policy serializes")
            );
        }
        Some("--fetch") => {
            let Some(url) = args.get(1) else {
                eprintln!("{FETCH_USAGE}");
                std::process::exit(2);
            };
            let mut rules = String::new();
            let mut rest = args[2..].iter();
            while let Some(flag) = rest.next() {
                match (flag.as_str(), rest.next()) {
                    ("--filter-list", Some(path)) => match std::fs::read_to_string(path) {
                        Ok(text) => {
                            rules.push_str(&text);
                            rules.push('\n');
                        }
                        Err(e) => {
                            eprintln!("error: filter list {}: {e}", sanitize(path));
                            std::process::exit(1);
                        }
                    },
                    _ => {
                        eprintln!("{FETCH_USAGE}");
                        std::process::exit(2);
                    }
                }
            }
            if let Err(e) = fetch(&policy, url, &rules) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        _ => {
            println!("Dawdle {} (pre-alpha)", env!("CARGO_PKG_VERSION"));
            println!("No rendering engine is embedded yet; see docs/ARCHITECTURE.md.");
            println!("  dawdle --print-policy [--config <file>] [--site <host>]");
            println!("                              show the effective privacy policy");
            println!(
                "  dawdle --fetch <https-url>  fetch a page under that policy (HTTPS-only, DoH)"
            );
            println!("      --filter-list <file>    block requests matching an Adblock Plus list (repeatable)");
        }
    }
}
