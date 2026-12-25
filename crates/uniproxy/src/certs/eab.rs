//! The external account binding of `tls.acme_eab`: its files, as the ACME client reads them.

use uniproxy_acme::{EabFiles, MacAlg};
use uniproxy_config::model::{AcmeEab, AcmeMacAlg};

/// The files of the binding. They are read by the client when an account is created, and only
/// then (see `uniproxy_acme::EabFiles`).
pub(super) fn files(eab: &AcmeEab) -> EabFiles {
    let alg = match eab.mac_alg {
        AcmeMacAlg::Hs256 => MacAlg::Hs256,
        AcmeMacAlg::Hs384 => MacAlg::Hs384,
        AcmeMacAlg::Hs512 => MacAlg::Hs512,
    };
    EabFiles { key_id_file: eab.key_id_file.clone(), mac_key_file: eab.mac_key_file.clone(), alg }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn the_algorithm_and_the_files_are_passed_on() {
        let e = AcmeEab { key_id_file: PathBuf::from("/k"), mac_key_file: PathBuf::from("/m"), mac_alg: AcmeMacAlg::Hs512 };
        let f = files(&e);
        assert_eq!((f.key_id_file, f.mac_key_file, f.alg), (PathBuf::from("/k"), PathBuf::from("/m"), MacAlg::Hs512));
    }
}
