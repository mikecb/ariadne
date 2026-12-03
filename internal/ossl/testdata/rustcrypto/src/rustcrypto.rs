// Performs a known number of each public-key operation with the pure-Rust
// crates: RustCrypto's and the dalek ones. Waits for a line on standard
// input before starting, and for another before exiting.
use ed25519_dalek::{Signer as _, Verifier as _};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::KemCore;
use rand::rngs::OsRng;
use rsa::signature::{Keypair, RandomizedSigner, SignatureEncoding};
use std::io::BufRead;

const N: usize = 3;

fn main() {
    let stdin = std::io::stdin();
    let mut line = String::new();
    println!("ready");
    stdin.lock().read_line(&mut line).unwrap();

    for _ in 0..N {
        // Two parties' keys for each agreement.
        let a = x25519_dalek::StaticSecret::random_from_rng(OsRng);
        let b = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::random_from_rng(OsRng));
        std::hint::black_box(a.diffie_hellman(&b));

        let a = p256::ecdh::EphemeralSecret::random(&mut OsRng);
        let b = p256::ecdh::EphemeralSecret::random(&mut OsRng).public_key();
        std::hint::black_box(a.diffie_hellman(&b).raw_secret_bytes().len());
        let a = p384::ecdh::EphemeralSecret::random(&mut OsRng);
        let b = p384::ecdh::EphemeralSecret::random(&mut OsRng).public_key();
        std::hint::black_box(a.diffie_hellman(&b).raw_secret_bytes().len());

        let k = p256::ecdsa::SigningKey::random(&mut OsRng);
        let sig: p256::ecdsa::Signature = k.sign(b"message");
        k.verifying_key().verify(b"message", &sig).unwrap();
        let k = p384::ecdsa::SigningKey::random(&mut OsRng);
        let sig: p384::ecdsa::Signature = k.sign(b"message");
        k.verifying_key().verify(b"message", &sig).unwrap();

        let k = ed25519_dalek::SigningKey::generate(&mut OsRng);
        let sig = k.sign(b"message");
        k.verifying_key().verify(b"message", &sig).unwrap();

        let (dk, ek) = ml_kem::MlKem768::generate(&mut OsRng);
        let (ct, _) = ek.encapsulate(&mut OsRng).unwrap();
        dk.decapsulate(&ct).unwrap();
        let (dk, ek) = ml_kem::MlKem1024::generate(&mut OsRng);
        let (ct, _) = ek.encapsulate(&mut OsRng).unwrap();
        dk.decapsulate(&ct).unwrap();
    }
    let rk = rsa::RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let signer = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(rk.clone());
    let verifier = signer.verifying_key();
    for _ in 0..N {
        let sig = signer.sign_with_rng(&mut OsRng, b"message");
        rsa::signature::Verifier::verify(&verifier, b"message", &sig).unwrap();
        std::hint::black_box(sig.to_vec());
        let ct = rk.to_public_key().encrypt(&mut OsRng, rsa::Pkcs1v15Encrypt, b"secret").unwrap();
        rk.decrypt(rsa::Pkcs1v15Encrypt, &ct).unwrap();
        let ct = rk.to_public_key().encrypt(&mut OsRng, rsa::Oaep::new::<rsa::sha2::Sha256>(), b"secret").unwrap();
        rk.decrypt(rsa::Oaep::new::<rsa::sha2::Sha256>(), &ct).unwrap();
    }
    let signer = rsa::pss::BlindedSigningKey::<rsa::sha2::Sha256>::new(rk.clone());
    let verifier = signer.verifying_key();
    for _ in 0..N {
        let sig = signer.sign_with_rng(&mut OsRng, b"message");
        rsa::signature::Verifier::verify(&verifier, b"message", &sig).unwrap();
    }

    println!("done");
    stdin.lock().read_line(&mut line).unwrap();
}
