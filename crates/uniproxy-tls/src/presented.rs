//! Which certificate a client was shown. rustls does not tell, but it asks the resolver on the
//! thread that runs the handshake.

use std::cell::RefCell;
use std::fmt;
use std::sync::Arc;

use rustls::sign::CertifiedKey;

thread_local! {
    /// What the resolver gave to the last handshake step on this thread.
    static CHOSEN: RefCell<Option<Presented>> = const { RefCell::new(None) };
}

/// The resolver has chosen `key`, which is called `name` in the configuration when it is kept.
pub(crate) fn chosen(key: &Option<Arc<CertifiedKey>>, name: Option<Arc<str>>) {
    CHOSEN.with(|c| *c.borrow_mut() = key.clone().map(|k| Presented(k, name)));
}

/// The certificate that the proxy has shown to a client.
#[derive(Clone)]
pub struct Presented(Arc<CertifiedKey>, Option<Arc<str>>);

impl Presented {
    /// Runs a step of a handshake; with its result comes the certificate, if one was chosen.
    pub(crate) fn by<T>(step: impl FnOnce() -> T) -> (T, Option<Presented>) {
        CHOSEN.with(|c| c.borrow_mut().take());
        let result = step();
        (result, CHOSEN.with(|c| c.borrow_mut().take()))
    }

    pub fn der(&self) -> Option<&[u8]> {
        self.0.cert.first().map(|c| c.as_ref())
    }

    /// The name of the certificate in the configuration (its file name or alias), when it was kept.
    pub fn name(&self) -> Option<&str> {
        self.1.as_deref()
    }
}

impl fmt::Debug for Presented {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Presented")
    }
}
