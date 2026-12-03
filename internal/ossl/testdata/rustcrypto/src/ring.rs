// Performs a known number of each public-key operation with ring. Waits for
// a line on standard input before starting, and for another before exiting.
// ring cannot generate RSA keys: its argument is the path of one, in PKCS#8.
use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey};
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair};
use std::io::BufRead;

const N: usize = 3;

fn main() {
    let stdin = std::io::stdin();
    let mut line = String::new();
    println!("ready");
    stdin.lock().read_line(&mut line).unwrap();

    let rng = SystemRandom::new();
    for _ in 0..N {
        for alg in [&agreement::X25519, &agreement::ECDH_P256, &agreement::ECDH_P384] {
            let a = EphemeralPrivateKey::generate(alg, &rng).unwrap();
            let b = EphemeralPrivateKey::generate(alg, &rng).unwrap();
            let peer = UnparsedPublicKey::new(alg, b.compute_public_key().unwrap());
            agreement::agree_ephemeral(a, &peer, |_| ()).unwrap();
        }
        for (sign, verify) in [
            (&signature::ECDSA_P256_SHA256_ASN1_SIGNING, &signature::ECDSA_P256_SHA256_ASN1),
            (&signature::ECDSA_P384_SHA384_ASN1_SIGNING, &signature::ECDSA_P384_SHA384_ASN1),
        ] {
            let doc = EcdsaKeyPair::generate_pkcs8(sign, &rng).unwrap();
            let k = EcdsaKeyPair::from_pkcs8(sign, doc.as_ref(), &rng).unwrap();
            let sig = k.sign(&rng, b"message").unwrap();
            signature::UnparsedPublicKey::new(verify, k.public_key().as_ref()).verify(b"message", sig.as_ref()).unwrap();
        }
        let doc = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let k = Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
        let sig = k.sign(b"message");
        signature::UnparsedPublicKey::new(&signature::ED25519, k.public_key().as_ref()).verify(b"message", sig.as_ref()).unwrap();
    }
    let der = std::fs::read(std::env::args().nth(1).expect("an RSA key")).unwrap();
    let rk = RsaKeyPair::from_pkcs8(&der).unwrap();
    for _ in 0..N {
        let mut sig = vec![0u8; rk.public().modulus_len()];
        rk.sign(&signature::RSA_PKCS1_SHA256, &rng, b"message", &mut sig).unwrap();
        signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, rk.public_key().as_ref()).verify(b"message", &sig).unwrap();
    }

    println!("done");
    stdin.lock().read_line(&mut line).unwrap();
}
