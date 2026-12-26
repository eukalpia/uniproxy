//! Dynamic cookies (`cookie ... dynamic` of HAProxy): the cookie of a server is made of a secret key and
//! of its address, so all load balancers with the same key, also those with HAProxy, call it the same.

use std::net::{IpAddr, SocketAddr};
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};

use uniproxy_acl::conv::xxh64;

/// What the servers of a backend have in common. The runtime API changes it.
#[derive(Default)]
pub struct DynamicCookies {
    on: AtomicBool,
    key: Mutex<Option<Box<[u8]>>>,
}

impl DynamicCookies {
    /// On if there is a non-empty key.
    pub fn new(key: Option<&str>) -> DynamicCookies {
        let key = key.filter(|k| !k.is_empty());
        DynamicCookies { on: AtomicBool::new(key.is_some()), key: Mutex::new(key.map(|k| k.as_bytes().into())) }
    }

    /// Without a key there is nothing to turn on.
    pub fn turn(&self, on: bool) -> Result<(), &'static str> {
        if on && self.key.lock().unwrap_or_else(PoisonError::into_inner).is_none() {
            return Err("No dynamic cookie key is set for this backend.");
        }
        self.on.store(on, Relaxed);
        Ok(())
    }

    pub(super) fn set_key(&self, key: &[u8]) {
        *self.key.lock().unwrap_or_else(PoisonError::into_inner) = Some(key.into());
    }
}

/// The dynamic cookie of one server.
pub(super) struct Dynamic {
    cookies: Arc<DynamicCookies>,
    /// 0: it has none yet.
    hash: AtomicU64,
}

impl Dynamic {
    pub fn new(cookies: Arc<DynamicCookies>) -> Dynamic {
        Dynamic { cookies, hash: AtomicU64::new(0) }
    }

    /// To be called whenever the key or the address has changed. A unix socket has no address to make a
    /// cookie of.
    pub fn refresh(&self, addr: impl FnOnce() -> Option<SocketAddr>) {
        // The address is looked at under the lock: the last of several calls knows the latest.
        let key = self.cookies.key.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((key, addr)) = key.as_deref().zip(addr()) {
            self.hash.store(hash_of(key, addr), Relaxed);
        }
    }

    /// `None`: it is the other cookie of the server that counts.
    pub fn cookie(&self) -> Option<Cookie<'static>> {
        let hash = self.cookies.on.load(Relaxed).then(|| self.hash.load(Relaxed)).filter(|&hash| hash != 0)?;
        Some(Cookie::Hashed(std::array::from_fn(|i| b"0123456789abcdef"[(hash >> (60 - 4 * i)) as usize & 15])))
    }
}

/// The cookie that names a server.
pub enum Cookie<'a> {
    Given(&'a [u8]),
    /// 16 hexadecimal digits.
    Hashed([u8; 16]),
}

impl Deref for Cookie<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Cookie::Given(text) => text,
            Cookie::Hashed(text) => text,
        }
    }
}

/// `srv_set_dyncookie` of HAProxy: XXH64 of the key, the bytes of the address, and the port in four.
pub fn hash_of(key: &[u8], addr: SocketAddr) -> u64 {
    let port = u32::from(addr.port()).to_be_bytes();
    let bytes = match addr.ip() {
        IpAddr::V4(ip) => [key, &ip.octets(), &port].concat(),
        IpAddr::V6(ip) => [key, &ip.octets(), &port].concat(),
    };
    xxh64(&bytes, 0)
}
