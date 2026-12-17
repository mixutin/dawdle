use dawdle_core::PrivacyPolicy;

fn main() {
    let policy = PrivacyPolicy::default();
    if let Err(e) = policy.validate() {
        eprintln!("invalid policy: {e}");
        std::process::exit(1);
    }

    if std::env::args().any(|a| a == "--print-policy") {
        println!(
            "{}",
            serde_json::to_string_pretty(&policy).expect("policy serializes")
        );
        return;
    }

    println!("Dawdle {} (pre-alpha)", env!("CARGO_PKG_VERSION"));
    println!("No rendering engine is embedded yet; see docs/ARCHITECTURE.md.");
    println!("Run with --print-policy to see the default privacy policy.");
}
