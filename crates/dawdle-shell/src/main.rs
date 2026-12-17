use dawdle_core::PrivacyPolicy;
use dawdle_net::Fetcher;

/// Fetched content is untrusted: drop control characters so a page cannot inject terminal escapes.
fn sanitize(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect()
}

fn fetch(policy: &PrivacyPolicy, url: &str) -> Result<(), Box<dyn std::error::Error>> {
    let fetcher = Fetcher::new(policy)?;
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

fn main() {
    let policy = PrivacyPolicy::default();
    if let Err(e) = policy.validate() {
        eprintln!("invalid policy: {e}");
        std::process::exit(1);
    }

    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--print-policy") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&policy).expect("policy serializes")
            );
        }
        Some("--fetch") => {
            let Some(url) = args.get(1) else {
                eprintln!("usage: dawdle --fetch <https-url>");
                std::process::exit(2);
            };
            if let Err(e) = fetch(&policy, url) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        _ => {
            println!("Dawdle {} (pre-alpha)", env!("CARGO_PKG_VERSION"));
            println!("No rendering engine is embedded yet; see docs/ARCHITECTURE.md.");
            println!("  dawdle --print-policy       show the default privacy policy");
            println!(
                "  dawdle --fetch <https-url>  fetch a page under that policy (HTTPS-only, DoH)"
            );
        }
    }
}
