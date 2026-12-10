//! `aegis-bench [--aegis PATH] [-n N]`
use std::path::PathBuf;

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let mut exe = aegis_bench::default_aegis_exe();
    let mut n = 10_000;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--aegis" => exe = PathBuf::from(args.next().expect("--aegis PATH")),
            "-n" => n = args.next().expect("-n N").parse()?,
            "-h" | "--help" => {
                println!("usage: aegis-bench [--aegis PATH] [-n REQUESTS]");
                return Ok(());
            }
            other => anyhow::bail!("unknown argument {other}"),
        }
    }
    if !exe.exists() {
        anyhow::bail!(
            "can't find aegis-mcp at {} (build it first: cargo build --release -p aegis-cli)",
            exe.display()
        );
    }
    print!(
        "{}",
        aegis_bench::run(&exe, n, &[1024, 16 * 1024, 64 * 1024])?
    );
    Ok(())
}
