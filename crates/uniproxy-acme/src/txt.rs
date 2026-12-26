//! The lookup of TXT records that `challenge-ready dns` waits for. The client does not open sockets:
//! the runtime gives it a lookup that asks the resolvers of the configuration.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;

/// What a lookup gives: the values of the TXT records of the name, or why it could not look.
pub type LookupFuture = Pin<Box<dyn Future<Output = Result<Vec<Vec<u8>>, String>>>>;

/// Looks up TXT records of a name.
pub trait TxtLookup {
    fn lookup(&self, name: &str) -> LookupFuture;
}

/// The lookup of a client, shared. Clones share it.
#[derive(Clone)]
pub struct TxtSource(pub Rc<dyn TxtLookup>);

impl fmt::Debug for TxtSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TxtSource")
    }
}
