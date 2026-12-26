#![no_main]

use libfuzzer_sys::fuzz_target;
use uniproxy_ssi::{LONGEST, Page, Pull, Variables};

struct Known;

impl Variables for Known {
    fn get(&self, name: &str) -> Option<Vec<u8>> {
        (name == "a").then(|| b"<!--#include virtual=\"/visitor\" -->".to_vec())
    }
}

fn show(page: &[u8], piece: usize, enough: usize) -> Vec<u8> {
    let mut p = Page::new("/dir/page", false);
    let (mut out, mut pieces, mut last) = (Vec::new(), page.chunks(piece), false);
    loop {
        match p.pull(&mut out, enough, last, &Known) {
            Pull::More => {}
            Pull::Include(address) => {
                assert!(address.starts_with('/') && !address.starts_with("//") && !address.contains(['$', ' ', '#']), "{address}");
                assert!(address != "/visitor" || page.windows(8).any(|w| w == b"/visitor"), "a visitor has chosen");
                p.included(Some(b"[]".to_vec()));
            }
            Pull::Wants if last => return out,
            Pull::Wants => {
                assert!(p.waiting() <= LONGEST);
                match pieces.next() {
                    Some(piece) => p.push(piece),
                    None => last = true,
                }
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let whole = show(data, data.len().max(1), usize::MAX);
    assert_eq!(show(data, 1, 1), whole, "the pieces matter");
});
