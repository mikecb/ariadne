// Sets up a known number of AEAD keys, then hashes for a while, with the
// library named by its argument ("aws-lc-rs" or "ring"; or "rustcrypto",
// whose AEADs are only seen encrypting, so it encrypts too), following the
// protocol of the C programs in ../sym: it says "ready" and waits for a
// line; sets the keys up and says "done"; told again, hashes for about three
// seconds and says "done"; then waits for its input to close.
use std::io::{BufRead, Read};
use std::time::{Duration, Instant};

macro_rules! run {
    ($c:ident) => {{
        use $c::{aead, digest};
        wait("ready");
        for (alg, n) in [(&aead::AES_128_GCM, 1), (&aead::AES_256_GCM, 2), (&aead::CHACHA20_POLY1305, 3)] {
            for _ in 0..n {
                let key = vec![7u8; alg.key_len()];
                std::hint::black_box(aead::LessSafeKey::new(aead::UnboundKey::new(alg, &key).unwrap()));
            }
        }
        wait("done");
        let end = Instant::now() + Duration::from_secs(3);
        while Instant::now() < end {
            std::hint::black_box(digest::digest(&digest::SHA256, b"message"));
            std::hint::black_box(digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, b"message"));
            for alg in [&digest::SHA384, &digest::SHA512] {
                let mut c = digest::Context::new(alg);
                c.update(b"message");
                std::hint::black_box(c.finish());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        println!("done");
    }};
}

fn wait(say: &str) {
    println!("{say}");
    std::io::stdin().lock().read_line(&mut String::new()).unwrap();
}

// RustCrypto's crates: nothing to count before the sampling window, then
// messages sealed and opened with each AEAD, and each digest.
fn rustcrypto() {
    use aes_gcm::aead::{Aead, KeyInit};
    use sha2::Digest;
    wait("ready");
    wait("done");
    let key = [7u8; 32];
    let (a128, a256) = (aes_gcm::Aes128Gcm::new_from_slice(&key[..16]).unwrap(), aes_gcm::Aes256Gcm::new_from_slice(&key).unwrap());
    let (cc, xc) = (chacha20poly1305::ChaCha20Poly1305::new_from_slice(&key).unwrap(), chacha20poly1305::XChaCha20Poly1305::new_from_slice(&key).unwrap());
    let (n12, n24) = ([0u8; 12], [0u8; 24]);
    des_keys(&key);
    let end = Instant::now() + Duration::from_secs(3);
    while Instant::now() < end {
        let ct = a128.encrypt((&n12).into(), b"message".as_ref()).unwrap();
        a128.decrypt((&n12).into(), ct.as_ref()).unwrap();
        std::hint::black_box(a256.encrypt((&n12).into(), b"message".as_ref()).unwrap());
        std::hint::black_box(cc.encrypt((&n12).into(), b"message".as_ref()).unwrap());
        std::hint::black_box(xc.encrypt((&n24).into(), b"message".as_ref()).unwrap());
        std::hint::black_box(sha2::Sha256::digest(b"message"));
        std::hint::black_box(sha2::Sha384::digest(b"message"));
        std::hint::black_box(sha1::Sha1::digest(b"message"));
        std::hint::black_box(md5::Md5::digest(b"message"));
        std::hint::black_box(sha3::Sha3_256::digest(b"message"));
        std::hint::black_box(blake2::Blake2b512::digest(b"message"));
        std::hint::black_box(blake2::Blake2s256::digest(b"message"));
        other_ciphers(&key);
        std::thread::sleep(Duration::from_millis(5));
    }
    println!("done");
}

// The other RustCrypto ciphers, each keyed once per pass.
fn other_ciphers(key: &[u8; 32]) {
    use aes_gcm::aead::{Aead, KeyInit};
    use cipher::{BlockEncrypt, BlockEncryptMut, KeyIvInit, StreamCipher};
    let mut buf = [0u8; 32];
    let b = aes::Aes128::new_from_slice(&key[..16]).unwrap();
    b.encrypt_block((&mut buf[..16]).into());
    let mut c = ctr::Ctr128BE::<aes::Aes256>::new(key.into(), (&[0u8; 16]).into());
    c.apply_keystream(&mut buf);
    let e = cbc::Encryptor::<aes::Aes128>::new((&key[..16]).into(), (&[0u8; 16]).into());
    std::hint::black_box(e.encrypt_padded_vec_mut::<cipher::block_padding::Pkcs7>(b"message"));
    let s = aes_gcm_siv::Aes256GcmSiv::new_from_slice(key).unwrap();
    std::hint::black_box(s.encrypt((&[0u8; 12]).into(), b"message".as_ref()).unwrap());
    let m = ccm::Ccm::<aes::Aes128, ccm::consts::U16, ccm::consts::U13>::new_from_slice(&key[..16]).unwrap();
    std::hint::black_box(m.encrypt((&[0u8; 13]).into(), b"message".as_ref()).unwrap());
    let f = cfb_mode::Encryptor::<aes::Aes128>::new((&key[..16]).into(), (&[0u8; 16]).into());
    cipher::AsyncStreamCipher::encrypt(f, &mut buf);
    let mut o = ofb::Ofb::<aes::Aes256>::new(key.into(), (&[0u8; 16]).into());
    o.apply_keystream(&mut buf);
    let x = xts_mode::Xts128::<aes::Aes128>::new(aes::Aes128::new_from_slice(&key[..16]).unwrap(), aes::Aes128::new_from_slice(&key[16..]).unwrap());
    x.encrypt_area(&mut buf, 32, 0, xts_mode::get_tweak_default);
    let mut ch = chacha20::ChaCha20::new(key.into(), (&[0u8; 12]).into());
    ch.apply_keystream(&mut buf);
    let mut xch = chacha20::XChaCha20::new(key.into(), (&[0u8; 24]).into());
    xch.apply_keystream(&mut buf);
    std::hint::black_box(buf);
}

// A 3DES key and a DES key: four DES key schedules.
fn des_keys(key: &[u8; 32]) {
    use cipher::{BlockEncrypt, KeyInit};
    let mut blk = [0u8; 8];
    des::TdesEde3::new_from_slice(&key[..24]).unwrap().encrypt_block((&mut blk).into());
    des::Des::new_from_slice(&key[..8]).unwrap().encrypt_block((&mut blk).into());
    std::hint::black_box(blk);
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("rustcrypto") => rustcrypto(),
        Some("ring") => run!(ring),
        _ => run!(aws_lc_rs),
    }
    std::io::stdin().read_to_end(&mut Vec::new()).unwrap();
}
