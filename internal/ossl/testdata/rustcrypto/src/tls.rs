// Completes TLS 1.3 handshakes between a rustls client and server in this
// process, with the crypto provider named by its argument ("aws-lc-rs" or
// "ring"), so a test can see the operations rustls itself asks for. Waits
// for a line on standard input before starting, and for another before
// exiting.
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use std::io::BufRead;
use std::sync::Arc;

const N: usize = 3;

fn main() {
    let provider: Arc<CryptoProvider> = Arc::new(match std::env::args().nth(1).as_deref() {
        Some("ring") => rustls::crypto::ring::default_provider(),
        // With the post-quantum hybrid group first, as rustls is moving to.
        _ => {
            let mut p = rustls::crypto::aws_lc_rs::default_provider();
            p.kx_groups.insert(0, rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768);
            p
        }
    });
    // The certificate is made before the test starts counting.
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap().self_signed(&key).unwrap();
    let cert_der: CertificateDer<'static> = cert.der().clone();
    let key_der = key.serialize_der();

    let stdin = std::io::stdin();
    let mut line = String::new();
    println!("ready");
    stdin.lock().read_line(&mut line).unwrap();

    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();
    let mut client = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    // Every handshake in full: a resumed one has no signature.
    client.resumption = rustls::client::Resumption::disabled();
    let client = Arc::new(client);
    let server = Arc::new(
        ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)))
            .unwrap(),
    );
    for _ in 0..N {
        let mut c = ClientConnection::new(client.clone(), ServerName::try_from("localhost").unwrap()).unwrap();
        let mut s = ServerConnection::new(server.clone()).unwrap();
        while c.is_handshaking() || s.is_handshaking() {
            let mut buf = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut buf).unwrap();
            }
            let mut r = &buf[..];
            while !r.is_empty() {
                s.read_tls(&mut r).unwrap();
                s.process_new_packets().unwrap();
            }
            let mut buf = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut buf).unwrap();
            }
            let mut r = &buf[..];
            while !r.is_empty() {
                c.read_tls(&mut r).unwrap();
                c.process_new_packets().unwrap();
            }
        }
        println!("{:?}", c.negotiated_key_exchange_group().map(|g| g.name()));
    }

    println!("done");
    stdin.lock().read_line(&mut line).unwrap();
}
