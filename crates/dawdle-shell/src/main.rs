use dawdle_core::PrivacyPolicy;
use dawdle_filter::{AllowList, Filter};
use dawdle_net::Browser;

const USAGE: &str = "\
usage: dawdle [--config <file>] [--site <host>] [--security-level <level>] <command>
levels: standard | safer | safest (default: safest, or the config's security_level)
commands:
  --print-policy                 show the effective privacy policy
  --print-profile                show the fingerprint profile derived from it (JSON)
  --fetch <url>... [--filter-list <file>]...
                                 fetch pages in one tab (HTTPS-only, DoH, partitioned cookies)";

/// Fetched content is untrusted: drop control characters so a page cannot inject terminal escapes.
fn sanitize(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help,
    PrintPolicy,
    PrintProfile,
    Fetch {
        urls: Vec<String>,
        filter_lists: Vec<String>,
    },
}

#[derive(Debug, PartialEq, Eq)]
struct Args {
    config: Option<String>,
    level: Option<dawdle_core::SecurityLevel>,
    site: Option<String>,
    command: Command,
}

/// Global options may appear anywhere; `--fetch` takes every following
/// non-flag argument as a URL.
fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut config = None;
    let mut site = None;
    let mut level = None;
    let mut command: Option<&str> = None;
    let mut urls = Vec::new();
    let mut filter_lists = Vec::new();
    let mut it = args.iter().peekable();
    while let Some(a) = it.next() {
        let mut value = |flag: &str| {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match a.as_str() {
            "--config" => config = Some(value("--config")?),
            "--site" => site = Some(value("--site")?),
            "--security-level" => {
                let v = value("--security-level")?;
                level = Some(
                    dawdle_core::SecurityLevel::parse(&v)
                        .ok_or_else(|| format!("unknown security level '{}'", sanitize(&v)))?,
                );
            }
            "--filter-list" => filter_lists.push(value("--filter-list")?),
            c @ ("--print-policy" | "--print-profile" | "--fetch" | "-h" | "--help") => {
                if command.is_some() {
                    return Err("only one command may be given".into());
                }
                command = Some(c);
                if c == "--fetch" {
                    while let Some(u) = it.next_if(|u| !u.starts_with("--")) {
                        urls.push(u.clone());
                    }
                }
            }
            other => return Err(format!("unknown argument '{}'", sanitize(other))),
        }
    }
    if command != Some("--fetch") && !filter_lists.is_empty() {
        return Err("--filter-list only applies to --fetch".into());
    }
    let command = match command {
        Some("--print-policy") => Command::PrintPolicy,
        Some("--print-profile") => Command::PrintProfile,
        Some("--fetch") if urls.is_empty() => return Err("--fetch needs at least one URL".into()),
        Some("--fetch") => Command::Fetch { urls, filter_lists },
        _ => Command::Help,
    };
    Ok(Args {
        config,
        level,
        site,
        command,
    })
}

fn fetch(
    policy: &PrivacyPolicy,
    urls: &[String],
    rules: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let filter = Filter::from_policy(policy, rules, AllowList::new());
    let tab = Browser::with_filter(policy, filter)?.open_tab()?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    for url in urls {
        let page = rt.block_on(tab.fetch(url))?;
        let cookies = tab.partition(&page.final_url).map(|j| j.len()).unwrap_or(0);
        eprintln!(
            "{} {} ({}; {cookies} cookie(s) in this tab's partition)",
            page.status,
            sanitize(&page.final_url),
            sanitize(page.content_type.as_deref().unwrap_or("unknown type"))
        );
        println!("{}", sanitize(&String::from_utf8_lossy(&page.body)));
    }
    Ok(())
}

fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = host.rsplit_once(':').map_or(host, |(h, _)| h);
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

fn fail(msg: &str, code: i32) -> ! {
    eprintln!("{msg}");
    std::process::exit(code)
}

fn main() {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let args = parse_args(&raw).unwrap_or_else(|e| fail(&format!("error: {e}\n{USAGE}"), 2));

    let mut config = match &args.config {
        Some(path) => {
            dawdle_core::Config::load(path).unwrap_or_else(|e| fail(&format!("error: {e}"), 1))
        }
        None => dawdle_core::Config::default(),
    };
    if let Some(level) = args.level {
        config = config
            .with_security_level(level)
            .unwrap_or_else(|e| fail(&format!("error: {e}"), 1));
    }
    for w in config.loosened() {
        eprintln!("warning: loosened: {w}");
    }
    // Per-site overrides apply to the site being visited unless --site says otherwise.
    let site = args.site.clone().or_else(|| match &args.command {
        Command::Fetch { urls, .. } => host_of(&urls[0]),
        _ => None,
    });
    let policy: PrivacyPolicy = config.policy_for(site.as_deref().unwrap_or(""));
    if let Err(e) = policy.validate() {
        fail(&format!("invalid policy: {e}"), 1);
    }

    match args.command {
        Command::PrintPolicy => println!(
            "{}",
            serde_json::to_string_pretty(&policy).expect("policy serializes")
        ),
        Command::PrintProfile => println!(
            "{}",
            serde_json::to_string_pretty(&dawdle_core::FingerprintProfile::from_policy(&policy))
                .expect("profile serializes")
        ),
        Command::Fetch { urls, filter_lists } => {
            let mut rules = String::new();
            for path in &filter_lists {
                match std::fs::read_to_string(path) {
                    Ok(text) => {
                        rules.push_str(&text);
                        rules.push('\n');
                    }
                    Err(e) => fail(&format!("error: filter list {}: {e}", sanitize(path)), 1),
                }
            }
            if let Err(e) = fetch(&policy, &urls, &rules) {
                fail(&format!("error: {e}"), 1);
            }
        }
        Command::Help => {
            println!("Dawdle {} (pre-alpha)", env!("CARGO_PKG_VERSION"));
            println!("No rendering engine is embedded yet; see docs/ARCHITECTURE.md.");
            println!("{USAGE}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Result<Args, String> {
        let v: Vec<String> = s.split_whitespace().map(String::from).collect();
        parse_args(&v)
    }

    #[test]
    fn global_options_work_before_or_after_the_command() {
        let a = parse("--config c.toml --fetch https://a.example").unwrap();
        let b = parse("--fetch https://a.example --config c.toml").unwrap();
        assert_eq!(a, b);
        assert_eq!(a.config.as_deref(), Some("c.toml"));
    }

    #[test]
    fn fetch_takes_several_urls_and_filter_lists() {
        let a =
            parse("--fetch https://a.example https://b.example --filter-list x --filter-list y")
                .unwrap();
        assert_eq!(
            a.command,
            Command::Fetch {
                urls: vec!["https://a.example".into(), "https://b.example".into()],
                filter_lists: vec!["x".into(), "y".into()],
            }
        );
    }

    #[test]
    fn bad_arguments_are_rejected() {
        assert!(parse("--fetch").is_err());
        assert!(parse("--fetch --filter-list x").is_err());
        assert!(parse("--config").is_err());
        assert!(parse("--print-policy --fetch https://a.example").is_err());
        assert!(parse("--print-policy --filter-list x").is_err());
        assert!(parse("--bogus").is_err());
    }

    #[test]
    fn no_arguments_is_help() {
        assert_eq!(parse("").unwrap().command, Command::Help);
        assert_eq!(
            parse("--print-policy").unwrap().command,
            Command::PrintPolicy
        );
        let p = parse("--print-profile --config c.toml").unwrap();
        assert_eq!(p.command, Command::PrintProfile);
    }

    #[test]
    fn security_level_flag() {
        use dawdle_core::SecurityLevel;
        let a = parse("--security-level standard --print-policy").unwrap();
        assert_eq!(a.level, Some(SecurityLevel::Standard));
        assert!(parse("--security-level paranoid --print-policy").is_err());
        assert!(parse("--security-level").is_err());
    }

    #[test]
    fn host_of_handles_ports_userinfo_and_paths() {
        assert_eq!(
            host_of("https://Example.COM/x").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            host_of("https://u:p@a.example:8443/?q").as_deref(),
            Some("a.example")
        );
        assert_eq!(host_of("nonsense"), None);
    }
}
