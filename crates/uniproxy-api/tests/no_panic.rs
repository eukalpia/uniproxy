//! The parser and executor never panic on arbitrary input.

use proptest::prelude::*;
use uniproxy_api::{Level, Session, execute, parse_line};

mod mock {
    use uniproxy_api::{Backend, FrontendControl, Info, ServerControl, ServerState, StatRow};
    pub struct Empty;
    impl Backend for Empty {
        fn info(&self) -> Info {
            Info::default()
        }
        fn stats(&self) -> Vec<StatRow> {
            Vec::new()
        }
        fn servers(&self) -> Vec<ServerState> {
            Vec::new()
        }
        fn backend_names(&self) -> Vec<String> {
            Vec::new()
        }
        fn server(&mut self, _: &str, _: &str) -> Option<&mut dyn ServerControl> {
            None
        }
        fn frontend(&mut self, _: &str) -> Option<&mut dyn FrontendControl> {
            None
        }
    }
}

fn token_soup() -> impl Strategy<Value = String> {
    // Biased towards characters the grammar cares about.
    let alphabet: Vec<char> = "abcdefghijklmnopqrstuvwxyz0123456789 \t;\\/<>#@%.-_:=\"\n"
        .chars()
        .collect();
    prop::collection::vec(prop::sample::select(alphabet), 0..512)
        .prop_map(|v| v.into_iter().collect())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn parser_never_panics_on_arbitrary_text(s in ".*") {
        let _ = parse_line(&s);
    }

    #[test]
    fn parser_never_panics_on_grammar_soup(s in token_soup()) {
        let _ = parse_line(&s);
    }

    #[test]
    fn executor_never_panics_on_grammar_soup(s in token_soup()) {
        if let Ok(cmds) = parse_line(&s) {
            let mut be = mock::Empty;
            let mut session = Session::new(Level::Admin);
            for cmd in &cmds {
                let _ = execute(cmd, &mut session, &mut be);
            }
        }
    }
}
