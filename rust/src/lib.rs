//! GodotUnpacker 核心库（Rust 版）。
//! 算法移植自 GodotTool (GPL-3.0-only)。本项目以 GPL-3.0-only 发布。

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes256;
use anyhow::{anyhow, bail, Context, Result};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use zip::ZipArchive;

const ENGINE: &str = "lib/arm64-v8a/libgodot_android.so";
const INDEX: &str = "assets/assets.sparsepck";

pub type Key = [u8; 32];
pub type ProgressFn = dyn Fn(&str, usize, usize) + Send + Sync;

#[derive(Debug, Clone)]
pub struct Resource {
    pub path: String,
    pub size: u64,
    pub md5: [u8; 16],
    pub flags: u32,
}

#[derive(Debug)]
pub struct Analysis {
    pub key: Key,
    pub resources: Vec<Resource>,
    pub prefix: String,
    pub salt: Vec<u8>,
}

pub fn md5_of(data: &[u8]) -> [u8; 16] {
    use md5::Digest as _;
    let mut h = md5::Md5::new();
    h.update(data);
    let out = h.finalize();
    let mut a = [0u8; 16];
    a.copy_from_slice(&out);
    a
}

fn aes_encrypt_block(key: &Key, block: &mut [u8; 16]) {
    Aes256::new(key.into()).encrypt_block(block.into());
}

/// CFB128 解密：P_i = AES(prev) XOR C_i，首块 prev=IV。
pub fn cfb128_decrypt(key: &Key, iv: &[u8; 16], ct: &[u8]) -> Vec<u8> {
    let cipher = Aes256::new(key.into());
    let mut out = vec![0u8; ct.len()];
    let mut prev = [0u8; 16];
    prev.copy_from_slice(iv);
    for (i, chunk) in ct.chunks(16).enumerate() {
        let mut stream = prev;
        cipher.encrypt_block((&mut stream).into());
        for j in 0..chunk.len() {
            out[i * 16 + j] = chunk[j] ^ stream[j];
        }
        if chunk.len() == 16 {
            prev.copy_from_slice(chunk);
        } else {
            prev = [0u8; 16];
            prev[..chunk.len()].copy_from_slice(chunk);
        }
    }
    out
}

fn find_permutations(d: &[u8]) -> Vec<usize> {
    let mut counts = [0u8; 256];
    let mut distinct = 0usize;
    let mut perms = Vec::new();
    for i in 0..d.len() {
        let v = d[i] as usize;
        if v < 32 {
            if counts[v] == 0 { distinct += 1; }
            counts[v] += 1;
        }
        if i >= 32 {
            let prev = d[i - 32] as usize;
            if prev < 32 {
                counts[prev] -= 1;
                if counts[prev] == 0 { distinct -= 1; }
            }
        }
        if i >= 31 && distinct == 32 { perms.push(i - 31); }
    }
    perms
}

fn verify_key(key: &Key, pack: &[u8], off: usize) -> Option<(Vec<u8>, u32)> {
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&pack[off + 28..off + 44]);
    let mut probe = iv;
    aes_encrypt_block(key, &mut probe);
    for i in 0..16 { probe[i] ^= pack[off + 44 + i]; }
    let nlen = u32::from_le_bytes(probe[0..4].try_into().unwrap());
    if !(1..=16384).contains(&nlen) || probe[4] == 0 { return None; }
    let declared = u64::from_le_bytes(pack[off + 20..off + 28].try_into().unwrap());
    let csize = ((declared + 15) & !15) as usize;
    if off + 44 + csize > pack.len() { return None; }
    let plain = cfb128_decrypt(key, &iv, &pack[off + 44..off + 44 + csize]);
    let plain = &plain[..(declared as usize).min(plain.len())];
    if md5_of(plain) == pack[off + 4..off + 20] {
        Some((plain.to_vec(), u32::from_le_bytes(pack[off..off + 4].try_into().unwrap())))
    } else { None }
}

fn derive_key(so: &[u8], pack: &[u8], progress: &ProgressFn) -> Result<(Key, Vec<u8>, u32)> {
    let mut dirs = Vec::new();
    if pack.len() < 60 { bail!("sparsepck 过短"); }
    let limit = (pack.len() - 60).min(65536);
    for off in (72..limit).step_by(4) {
        let count = u32::from_le_bytes(pack[off..off + 4].try_into().unwrap());
        let length = u64::from_le_bytes(pack[off + 20..off + 28].try_into().unwrap());
        if !(1..=200_000).contains(&count) || !(16..=128 * 1024 * 1024).contains(&length) { continue; }
        if off + 44 + (((length + 15) & !15) as usize) == pack.len() {
            dirs.push(off);
            if dirs.len() >= 8 { break; }
        }
    }
    if dirs.is_empty() { bail!("找不到加密目录块"); }
    let perms = find_permutations(so);
    progress("静态推导密钥", 0, perms.len());
    let dirs = Arc::new(dirs);
    let done = AtomicUsize::new(0);

    let result: Option<(Key, Vec<u8>, u32)> = perms.par_iter().find_map_first(|&po| {
        done.fetch_add(1, Ordering::Relaxed);
        let p = &so[po..po + 32];
        let start = po.saturating_sub(1536);
        let end = (so.len() - 32).min(po + 1536);
        for ao in (start..end).step_by(16) {
            let a = &so[ao..ao + 32];
            for bo in (ao + 32..end).step_by(16) {
                let b = &so[bo..bo + 32];
                let mut key = [0u8; 32];
                for i in 0..32 { key[p[i] as usize] = a[i] ^ b[i]; }
                for &off in dirs.iter() {
                    if let Some((plain, count)) = verify_key(&key, pack, off) {
                        return Some((key, plain, count));
                    }
                }
            }
        }
        None
    });
    progress("静态推导密钥", perms.len(), perms.len());
    result.map(|(k, p, c)| (k, p, c)).ok_or_else(|| anyhow!("密钥推导失败"))
}

fn parse_directory(raw: &[u8], count: u32) -> Result<Vec<Resource>> {
    let mut p = 0usize;
    let mut out = Vec::with_capacity(count as usize);
    for _ in 0..count {
        if p + 4 > raw.len() { break; }
        let nlen = u32::from_le_bytes(raw[p..p + 4].try_into().unwrap()) as usize;
        p += 4;
        if !(1..=16384).contains(&nlen) || p + nlen + 36 > raw.len() { break; }
        let path = String::from_utf8_lossy(raw[p..p + nlen].split(|&b| b == 0).next().unwrap()).into_owned();
        p += nlen;
        let size = u64::from_le_bytes(raw[p + 8..p + 16].try_into().unwrap());
        let md5: [u8; 16] = raw[p + 16..p + 32].try_into().unwrap();
        let flags = u32::from_le_bytes(raw[p + 32..p + 36].try_into().unwrap());
        p += 36;
        out.push(Resource { path, size, md5, flags });
    }
    Ok(out)
}

pub fn hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 15) as usize] as char);
    }
    s
}

fn find_mapping(names: &std::collections::HashSet<String>, res: &[Resource], salt: &[u8]) -> Result<(String, Vec<u8>)> {
    let latin1_utf8: Vec<u8> = salt.iter().flat_map(|&b| {
        let mut buf = [0u8; 4];
        char::from(b).encode_utf8(&mut buf).as_bytes().to_vec()
    }).collect();
    for prefix in ["res://", ""] {
        for sv in [&latin1_utf8, &salt.to_vec()] {
            let ok = res.iter().take(16).all(|r| {
                let rel = if !prefix.is_empty() { r.path.strip_prefix("res://").unwrap_or(&r.path) } else { &r.path };
                let mut h = Sha256::new();
                h.update(prefix.as_bytes()); h.update(rel.as_bytes()); h.update(sv);
                names.contains(&format!("assets/{}", hex(&h.finalize())))
            });
            if ok { return Ok((prefix.to_string(), (*sv).clone())); }
        }
    }
    bail!("资源名映射失败")
}

pub fn analyze(apk: &Path, progress: &ProgressFn) -> Result<Analysis> {
    progress("读取 APK", 0, 4);
    let file = File::open(apk).context("打开 APK 失败")?;
    let mut z = ZipArchive::new(file).context("读取 ZIP 失败")?;
    let names: std::collections::HashSet<String> = z.file_names().map(|s| s.to_string()).collect();

    let mut so = Vec::new();
    z.by_name(ENGINE).context("缺少引擎 SO")?.read_to_end(&mut so)?;
    let mut pack = Vec::new();
    z.by_name(INDEX).context("缺少 sparsepck")?.read_to_end(&mut pack)?;
    progress("读取 APK", 4, 4);

    let (key, raw_dir, count) = derive_key(&so, &pack, progress)?;
    let resources = parse_directory(&raw_dir, count)?;
    progress("解析资源目录", resources.len(), resources.len());

    let (prefix, salt) = find_mapping(&names, &resources, &pack[40..72])?;
    Ok(Analysis { key, resources, prefix, salt })
}

pub fn extract(apk: &Path, out: &Path, analysis: &Analysis, progress: &ProgressFn) -> Result<(usize, usize)> {
    fs::create_dir_all(out)?;
    let file = File::open(apk)?;
    let mut z = ZipArchive::new(file)?;
    let total = analysis.resources.len();

    let mut blobs: Vec<(String, Vec<u8>)> = Vec::with_capacity(total);
    for (i, r) in analysis.resources.iter().enumerate() {
        let rel = if !analysis.prefix.is_empty() {
            r.path.strip_prefix("res://").unwrap_or(&r.path)
        } else { &r.path };
        let mut h = Sha256::new();
        h.update(analysis.prefix.as_bytes()); h.update(rel.as_bytes()); h.update(&analysis.salt);
        let name = format!("assets/{}", hex(&h.finalize()));
        let mut raw = Vec::new();
        let ok = match z.by_name(&name) {
            Ok(mut e) => e.read_to_end(&mut raw).is_ok(),
            Err(_) => false,
        };
        if !ok { raw.clear(); }
        blobs.push((rel.to_string(), raw));
        if i % 400 == 0 { progress("读取资源", i, total); }
    }

    let out = Arc::new(out.to_path_buf());
    let key = Arc::new(analysis.key);
    let okc = AtomicUsize::new(0);
    let failc = AtomicUsize::new(0);
    let done = AtomicUsize::new(0);

    blobs.par_iter().zip(analysis.resources.par_iter()).for_each(|((rel, raw), r)| {
        let result: Result<Vec<u8>> = (|| {
            if raw.is_empty() { bail!("资源缺失"); }
            if r.flags & 1 == 1 {
                if raw.len() < 40 { bail!("块过短"); }
                let declared = u64::from_le_bytes(raw[16..24].try_into().unwrap()) as usize;
                let mut iv = [0u8; 16];
                iv.copy_from_slice(&raw[24..40]);
                let pt = cfb128_decrypt(key.as_ref(), &iv, &raw[40..]);
                let pt = &pt[..declared.min(pt.len())];
                if md5_of(pt) != r.md5 { bail!("MD5 不符"); }
                Ok(pt.to_vec())
            } else {
                if raw.len() < r.size as usize { bail!("明文过短"); }
                Ok(raw[..r.size as usize].to_vec())
            }
        })();
        match result {
            Ok(pt) => {
                let target = out.join(rel);
                if let Some(parent) = target.parent() { let _ = fs::create_dir_all(parent); }
                if fs::write(&target, &pt).is_ok() { okc.fetch_add(1, Ordering::Relaxed); }
                else { failc.fetch_add(1, Ordering::Relaxed); }
            }
            Err(_) => { failc.fetch_add(1, Ordering::Relaxed); }
        }
        let d = done.fetch_add(1, Ordering::Relaxed);
        if d % 400 == 0 { progress("解密资源", d, total); }
    });
    progress("解密资源", total, total);
    Ok((okc.load(Ordering::Relaxed), failc.load(Ordering::Relaxed)))
}
