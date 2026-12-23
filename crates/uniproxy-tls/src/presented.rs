//! Which certificate a client was shown. rustls does not tell, but it asks the resolver on the
//! thread that runs the handshake.

use std::cell::Cell;
use std::fmt;
use std::sync::Arc;

use rustls::sign::CertifiedKey;

thread_local! {
    /// What the resolver gave to the last handshake step on this thread.
    static CHOSEN: Cell<Option<Arc<CertifiedKey>>> = const { Cell::new(None) };
}

/// The resolver has chosen `key`.
pub(crate) fn chosen(key: &Option<Arc<CertifiedKey>>) {
    CHOSEN.set(key.clone());
}

/// The certificate that the proxy has shown to a client.
#[derive(Clone)]
pub struct Presented(Arc<CertifiedKey>);

impl Presented {
    /// Runs a step of a handshake; with its result comes the certificate, if one was chosen.
    pub(crate) fn by<T>(step: impl FnOnce() -> T) -> (T, Option<Presented>) {
        CHOSEN.set(None);
        let result = step();
        (result, CHOSEN.take().map(Presented))
    }

    pub fn der(&self) -> Option<&[u8]> {
        self.0.cert.first().map(|c| c.as_ref())
    }
}

impl fmt::Debug for Presented {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Presented")
    }
}
