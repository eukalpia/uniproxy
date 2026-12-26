//! The keys of the sessions (`tune.ssl.keylog`): those that the other side has, on both sides, in both versions, and only
//! when somebody wants them kept.

use crate::common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{both, ca, leaf, run};
use rustls::pki_types::ServerName;
use uniproxy_rt::{TcpListener, TcpStream};
use uniproxy_tls::{CertStore, Secret, SessionKeys, TlsClientStream, TlsParams, TlsStream, TlsVersion, keep_keys, server_config_params};

/// What rustls itself says of the keys of a client, by their labels.
#[derive(Debug, Default)]
struct Told(Mutex<HashMap<String, RandomAndSecret>>);

type RandomAndSecret = (Vec<u8>, Vec<u8>);

impl rustls::KeyLog for Told {
    fn log(&self, label: &str, random: &[u8], secret: &[u8]) {
        self.0.lock().unwrap().insert(label.to_owned(), (random.to_vec(), secret.to_vec()));
    }
}

const OF_1_3: [(&str, Secret); 5] = [
    ("CLIENT_HANDSHAKE_TRAFFIC_SECRET", Secret::ClientHandshakeTraffic),
    ("SERVER_HANDSHAKE_TRAFFIC_SECRET", Secret::ServerHandshakeTraffic),
    ("CLIENT_TRAFFIC_SECRET_0", Secret::ClientTraffic0),
    ("SERVER_TRAFFIC_SECRET_0", Secret::ServerTraffic0),
    ("EXPORTER_SECRET", Secret::Exporter),
];

#[test]
fn the_keys_are_those_of_the_other_side_and_are_kept_only_on_request() {
    run(async {
        let ca = ca();
        let own = leaf(&ca, &["localhost"]);
        let connect = async |version, told: Option<Arc<Told>>, sni: bool| {
            let store = CertStore::from_pem(own.cert_pem.as_bytes(), own.key_pem.as_bytes()).unwrap();
            let server = server_config_params(Arc::new(store), &[], &TlsParams { min: version, max: version, ..TlsParams::default() }, None).unwrap();
            let mut client = common::client_cfg(&ca.pem, &[]);
            if let Some(told) = told {
                Arc::make_mut(&mut client).key_log = told;
            }
            let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = l.local_addr().unwrap();
            let accept = async {
                let tcp = l.accept().await.unwrap().0;
                match sni {
                    true => TlsStream::accept_with(tcp, None, |_| server, Duration::from_secs(10)).await,
                    false => TlsStream::accept(tcp, server, Duration::from_secs(10)).await,
                }
                .unwrap()
            };
            let dial = async { TlsClientStream::connect(TcpStream::connect(addr).await.unwrap(), ServerName::try_from("localhost").unwrap(), client).await.unwrap() };
            let (s, c) = both(accept, dial).await;
            (s.session_keys().cloned(), c.session_keys().cloned())
        };
        keep_keys(false);
        let (s, c) = connect(TlsVersion::Tls13, None, true).await;
        assert!(s.is_none() && c.is_none());

        keep_keys(true);
        for sni in [true, false] {
            let told = Arc::new(Told::default());
            let (s, _) = connect(TlsVersion::Tls13, Some(told.clone()), sni).await;
            let (_, c) = connect(TlsVersion::Tls13, None, sni).await;
            let s: SessionKeys = s.unwrap();
            for (label, which) in OF_1_3 {
                let told = told.0.lock().unwrap()[label].clone();
                assert_eq!((s.client_random(), s.secret(which)), (&told.0[..], Some(&told.1[..])), "{label}");
                assert!(c.as_ref().unwrap().secret(which).is_some(), "{label}");
            }
            assert!(s.secret(Secret::Master).is_none() && s.secret(Secret::ClientEarlyTraffic).is_none());

            let told = Arc::new(Told::default());
            let (s, _) = connect(TlsVersion::Tls12, Some(told.clone()), sni).await;
            let (s, told) = (s.unwrap(), told.0.lock().unwrap()["CLIENT_RANDOM"].clone());
            assert_eq!((s.client_random(), s.secret(Secret::Master)), (&told.0[..], Some(&told.1[..])));
            let (s, c) = connect(TlsVersion::Tls12, None, sni).await;
            assert_eq!(s.unwrap().secret(Secret::Master), c.unwrap().secret(Secret::Master), "each side has the same");
        }
        keep_keys(false);
    });
}
