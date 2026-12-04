// Sets up a known number of AEAD keys, then hashes for a while, with the
// library named by its argument ("aws-lc-rs" or "ring"), following the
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

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("ring") => run!(ring),
        _ => run!(aws_lc_rs),
    }
    std::io::stdin().read_to_end(&mut Vec::new()).unwrap();
}
