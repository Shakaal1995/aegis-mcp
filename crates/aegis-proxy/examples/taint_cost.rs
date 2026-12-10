//! Cost of the pieces of a taint check on a 64 KB argument:
//! `cargo run --release -p aegis-proxy --example taint_cost`
use std::time::Instant;
fn main() {
    let mut l = aegis_proxy::taint::TaintLedger::new(16, 9, 1, std::time::Duration::from_secs(60));
    l.record("fetch_web", "1", "The museum opens at nine. Tickets are sold at the north entrance and online; children under twelve enter free.");
    let mut x: u32 = 0x9E3779B9;
    let mut s = String::new();
    while s.len() < 65536 {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        s.push((b'a' + (x % 26) as u8) as char);
        if x.is_multiple_of(7) {
            s.push(' ');
        }
    }
    let v = serde_json::json!({"text": s.clone()});
    let t = Instant::now();
    for _ in 0..100 {
        l.check(&v);
    }
    println!("check: {:?}", t.elapsed() / 100);
    let t = Instant::now();
    for _ in 0..100 {
        std::hint::black_box(aegis_proxy::taint::normalise(&s));
    }
    println!("normalise: {:?}", t.elapsed() / 100);
    let n = aegis_proxy::taint::normalise(&s);
    let t = Instant::now();
    for _ in 0..100 {
        std::hint::black_box(aegis_proxy::taint::tokens(&n, 9).count());
    }
    println!(
        "tokens: {:?} ({} tokens)",
        t.elapsed() / 100,
        aegis_proxy::taint::tokens(&n, 9).count()
    );
}
