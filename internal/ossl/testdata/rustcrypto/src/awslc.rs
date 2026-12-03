// Performs a known number of each public-key operation with aws-lc-rs, the
// default backend of rustls. Waits for a line on standard input before
// starting, and for another before exiting.
use aws_lc_rs::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey};
use aws_lc_rs::kem::{self, DecapsulationKey};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair};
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
            agreement::agree_ephemeral(a, &peer, (), |_| Ok(())).unwrap();
        }
        for (sign, verify) in [
            (&signature::ECDSA_P256_SHA256_ASN1_SIGNING, &signature::ECDSA_P256_SHA256_ASN1),
            (&signature::ECDSA_P384_SHA384_ASN1_SIGNING, &signature::ECDSA_P384_SHA384_ASN1),
        ] {
            let k = EcdsaKeyPair::generate(sign).unwrap();
            let sig = k.sign(&rng, b"message").unwrap();
            signature::UnparsedPublicKey::new(verify, k.public_key().as_ref()).verify(b"message", sig.as_ref()).unwrap();
        }
        let k = Ed25519KeyPair::generate().unwrap();
        let sig = k.sign(b"message");
        signature::UnparsedPublicKey::new(&signature::ED25519, k.public_key().as_ref()).verify(b"message", sig.as_ref()).unwrap();

        for alg in [&kem::ML_KEM_768, &kem::ML_KEM_1024] {
            let dk = DecapsulationKey::generate(alg).unwrap();
            let (ct, _) = dk.encapsulation_key().unwrap().encapsulate().unwrap();
            dk.decapsulate(ct).unwrap();
        }
    }
    let rk = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
    for _ in 0..N {
        let mut sig = vec![0u8; rk.public_modulus_len()];
        rk.sign(&signature::RSA_PKCS1_SHA256, &rng, b"message", &mut sig).unwrap();
        signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, rk.public_key().as_ref()).verify(b"message", &sig).unwrap();
        rk.sign(&signature::RSA_PSS_SHA256, &rng, b"message", &mut sig).unwrap();
        signature::UnparsedPublicKey::new(&signature::RSA_PSS_2048_8192_SHA256, rk.public_key().as_ref()).verify(b"message", &sig).unwrap();
    }

    println!("done");
    stdin.lock().read_line(&mut line).unwrap();
}
