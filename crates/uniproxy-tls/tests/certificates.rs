//! How the certificate goes to the client: compressed if it can open it, and in records that are not
//! larger than the listener says.

use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::common::{ca, leaf};
use rustls::CertificateCompressionAlgorithm as Algorithm;
use rustls::compress::{CertDecompressor, DecompressionFailed};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use uniproxy_tls::{CertStore, TlsParams, server_config_params};

/// Opens certificates, and remembers how long they were on the way.
#[derive(Debug)]
struct Opens(Algorithm, AtomicUsize);

impl CertDecompressor for Opens {
    fn decompress(&self, input: &[u8], output: &mut [u8]) -> Result<(), DecompressionFailed> {
        self.1.store(input.len(), Ordering::Relaxed);
        let mut plain = Vec::new();
        match self.0 {
            Algorithm::Brotli => brotli::Decompressor::new(input, 4096).read_to_end(&mut plain),
            _ => flate2::read::ZlibDecoder::new(input).read_to_end(&mut plain),
        }
        .map_err(|_| DecompressionFailed)?;
        if plain.len() != output.len() {
            return Err(DecompressionFailed);
        }
        output.copy_from_slice(&plain);
        Ok(())
    }

    fn algorithm(&self) -> Algorithm {
        self.0
    }
}

/// A handshake with a client that opens these: the records of the server with their lengths, and
/// the length of the certificate if it came compressed.
fn handshake(params: &TlsParams, opens: &[&'static Opens]) -> (Vec<(u8, usize)>, Option<usize>) {
    let root = ca();
    // (With names that are much alike: there is something to compress, however long the signatures are.)
    let own = leaf(&root, &["localhost", "one.of-many.example.test", "two.of-many.example.test", "three.of-many.example.test"]);
    let store = CertStore::from_pem(own.cert_pem.as_bytes(), own.key_pem.as_bytes()).unwrap();
    let mut server = rustls::ServerConnection::new(server_config_params(Arc::new(store), &[], params, None).unwrap()).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(root.pem.as_bytes()).unwrap()).unwrap();
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.cert_decompressors = opens.iter().map(|o| *o as &dyn CertDecompressor).collect();
    let mut client = rustls::ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap()).unwrap();
    let mut records = Vec::new();
    for _ in 0..4 {
        let (mut up, mut down) = (Vec::new(), Vec::new());
        while client.wants_write() {
            client.write_tls(&mut up).unwrap();
        }
        server.read_tls(&mut up.as_slice()).unwrap();
        server.process_new_packets().unwrap();
        while server.wants_write() {
            server.write_tls(&mut down).unwrap();
        }
        let mut at = 0;
        while at < down.len() {
            let len = usize::from(u16::from_be_bytes([down[at + 3], down[at + 4]]));
            records.push((down[at], len));
            at += 5 + len;
        }
        client.read_tls(&mut down.as_slice()).unwrap();
        client.process_new_packets().unwrap();
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    let compressed = opens.iter().map(|o| o.1.swap(0, Ordering::Relaxed)).find(|n| *n > 0);
    (records, compressed)
}

fn opens(algorithm: Algorithm) -> &'static Opens {
    Box::leak(Box::new(Opens(algorithm, AtomicUsize::new(0))))
}

#[test]
fn a_client_that_can_open_it_gets_the_certificate_compressed() {
    let params = TlsParams::default();
    let (brotli, zlib) = (opens(Algorithm::Brotli), opens(Algorithm::Zlib));
    let (plain, none) = handshake(&params, &[]);
    assert_eq!(none, None, "a client that does not say it can is not asked to");
    for client in [&[brotli][..], &[zlib], &[zlib, brotli]] {
        let (records, compressed) = handshake(&params, client);
        assert!(compressed.is_some(), "{client:?}");
        let bytes = |r: &[(u8, usize)]| r.iter().map(|(_, n)| n).sum::<usize>();
        assert!(bytes(&records) < bytes(&plain), "{client:?}: {records:?} and {plain:?}");
    }
    let off = TlsParams { cert_compression: false, ..params };
    assert_eq!(handshake(&off, &[brotli, zlib]).1, None);
}

#[test]
fn no_record_is_larger_than_the_listener_says() {
    const DATA: u8 = 23;
    // What is encrypted has a type and a tag of its own.
    let largest = |params: &TlsParams| handshake(params, &[]).0.iter().filter(|(kind, _)| *kind == DATA).map(|(_, n)| *n).max().unwrap();
    assert!(largest(&TlsParams::default()) > 300);
    assert!(largest(&TlsParams { max_record: Some(200), ..TlsParams::default() }) <= 200 + 17);
}
