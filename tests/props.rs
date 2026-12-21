//! Property tests: the scanner never panics, and reports never leak the secret.

mod common;
use leakscan::config::Config;
use leakscan::report;
use leakscan::scanner::{Origin, Scanner};
use leakscan::sources::Stats;
use proptest::prelude::*;
use std::sync::LazyLock;

static CFG: LazyLock<Config> = LazyLock::new(|| Config::default_config().unwrap());

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn never_panics_on_arbitrary_text(s in "\\PC*") {
        let cfg = &*CFG;
        let _ = Scanner::new(cfg).scan(&s, &Origin { path: "p", commit: None, line_numbers: None });
    }

    #[test]
    fn never_panics_on_arbitrary_bytes(b in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let cfg = &*CFG;
        let s = String::from_utf8_lossy(&b);
        let _ = Scanner::new(cfg).scan(&s, &Origin { path: "p", commit: None, line_numbers: None });
    }

    #[test]
    fn found_secret_is_never_printed(prefix in "[a-z \n]{0,40}", seed in any::<u64>(), suffix in "[a-z \n]{0,40}") {
        let cfg = &*CFG;
        let token = common::github_token(seed);
        // The token starts at a word boundary, as it does in real files.
        let text = format!("{prefix} {token}\n{suffix}");
        let f = Scanner::new(cfg).scan(&text, &Origin { path: "p", commit: None, line_numbers: None });
        prop_assert!(f.iter().any(|x| x.secret == token));
        for out in [report::text(&f), report::json(&f, &Stats::default()), report::sarif(&f, &cfg.rules)] {
            prop_assert!(!out.contains(&token));
            prop_assert!(!out.contains(&token[..12]));
        }
    }

    #[test]
    fn line_numbers_are_exact(before in 0usize..50, seed in any::<u64>()) {
        let cfg = &*CFG;
        let text = format!("{}{}\n", "x\n".repeat(before), common::aws_key_id(seed));
        let f = Scanner::new(cfg).scan(&text, &Origin { path: "p", commit: None, line_numbers: None });
        prop_assert_eq!(f.len(), 1);
        prop_assert_eq!(f[0].line as usize, before + 1);
    }
}
