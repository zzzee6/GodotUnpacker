//! GodotUnpacker CLI —— 加密 Godot 4.4+ 资源包高速解包工具。
//! GPL-3.0-only；算法移植自 GodotTool。

use anyhow::Result;
use clap::Parser;
use godot_unpacker::{analyze, extract, hex};
use std::path::PathBuf;
use std::time::Instant;

#[derive(Parser, Debug)]
#[command(name = "GodotUnpacker", about = "Fast encrypted Godot 4.4+ resource unpacker")]
struct Args {
    apk: PathBuf,
    out: PathBuf,
    #[arg(long)]
    analyze_only: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let t0 = Instant::now();
    let progress = |stage: &str, cur: usize, total: usize| {
        if cur % 500 == 0 || cur == total {
            eprintln!("[*] {} {}/{}", stage, cur, total);
        }
    };

    let a = analyze(&args.apk, &progress)?;
    eprintln!("[*] 密钥: {}", hex(&a.key));
    eprintln!("[*] 资源: {} 条, 前缀 {:?}", a.resources.len(), a.prefix);

    if args.analyze_only {
        println!("key={}\nresources={}\nprefix={:?}", hex(&a.key), a.resources.len(), a.prefix);
        return Ok(());
    }

    let (ok, fail) = extract(&args.apk, &args.out, &a, &progress)?;
    eprintln!("[*] 完成: 成功 {} / 失败 {}, 用时 {:.2}s",
              ok, fail, t0.elapsed().as_secs_f64());
    Ok(())
}
