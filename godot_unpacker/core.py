"""Godot 4.4+ 加密资源包解包核心。

支持 GodotTool 兼容的加密 sparsepck 格式：
  - 从 libgodot_android.so 静态推导 AES-256 密钥（无需 root/frida）
  - 解密 assets/assets.sparsepck 目录
  - 解密全部资源块，按原始路径还原

算法移植自 GodotTool (https://github.com/tingdong105/GodotTool, GPL-3.0-only)
的 PackKeyResolver.kt / EncryptedPackAdapter.kt，并用 NodeMotion 1.0.4 实测验证。

本项目遵循 GPL-3.0-only 协议发布。
"""
from __future__ import annotations

import hashlib
import os
import struct
import zipfile
from dataclasses import dataclass
from typing import Callable, Iterator, Optional

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ENGINE = "lib/arm64-v8a/libgodot_android.so"
INDEX = "assets/assets.sparsepck"


class UnpackError(Exception):
    """解包过程中的可预期错误。"""


@dataclass
class Resource:
    path: str
    offset: int
    size: int
    md5: bytes
    flags: int

    @property
    def encrypted(self) -> bool:
        return bool(self.flags & 1)


@dataclass
class UnpackResult:
    key: bytes
    resources: list[Resource]
    prefix: str
    salt: bytes
    engine_path: str


Progress = Callable[[str, int, int], None]  # (阶段文字, 当前, 总数)


def _noop(*args):
    pass


def key_candidates(d: bytes) -> Iterator[tuple[bytes, int, int, int]]:
    """找 32 字节 0..31 排列作为置换表，枚举 A/B 生成候选密钥。

    yield (key, permutation_offset, a_offset, b_offset)
    """
    counts = [0] * 256
    distinct = 0
    perms: list[int] = []
    for i in range(len(d)):
        v = d[i]
        if v < 32:
            if counts[v] == 0:
                distinct += 1
            counts[v] += 1
        if i >= 32:
            prev = d[i - 32]
            if prev < 32:
                counts[prev] -= 1
                if counts[prev] == 0:
                    distinct -= 1
        if i >= 31 and distinct == 32:
            perms.append(i - 31)

    attempts = 0
    for po in perms:
        p = d[po:po + 32]
        start = max(0, po - 1536)
        end = min(len(d) - 32, po + 1536)
        for ao in range(start, end, 16):
            a = d[ao:ao + 32]
            for bo in range(ao + 32, end, 16):
                attempts += 1
                if attempts > 2_000_000:
                    return
                b = d[bo:bo + 32]
                key = bytearray(32)
                for i in range(32):
                    key[p[i]] = a[i] ^ b[i]
                yield bytes(key), po, ao, bo


def find_directories(pack: bytes) -> list[int]:
    """按结构特征找加密目录块起始偏移（通常 0x68）。"""
    offs: list[int] = []
    for off in range(72, min(len(pack) - 60, 65536), 4):
        count = struct.unpack_from("<I", pack, off)[0]
        length = struct.unpack_from("<Q", pack, off + 20)[0]
        if not (1 <= count <= 200000):
            continue
        if not (16 <= length <= 128 * 1024 * 1024):
            continue
        if off + 44 + ((length + 15) & -16) == len(pack):
            offs.append(off)
            if len(offs) >= 8:
                break
    return offs


def _verify_key(keys, pack: bytes, dirs: list[int]):
    """用目录块 MD5 校验候选密钥，成功返回 (key, P, A, B, 目录明文, count)。"""
    for key, po, ao, bo in keys:
        try:
            ecb = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
            for off in dirs:
                probe = ecb.update(pack[off + 28:off + 44])
                probe = bytes(a ^ b for a, b in zip(probe, pack[off + 44:off + 60]))
                nlen = struct.unpack_from("<I", probe, 0)[0]
                if not (1 <= nlen <= 16384) or probe[4] == 0:
                    continue
                declared = struct.unpack_from("<Q", pack, off + 20)[0]
                csize = (declared + 15) & -16
                iv = pack[off + 28:off + 44]
                plain = Cipher(algorithms.AES(key), modes.CFB(iv)).decryptor().update(
                    pack[off + 44:off + 44 + csize])[:declared]
                if hashlib.md5(plain).digest() == pack[off + 4:off + 20]:
                    count = struct.unpack_from("<I", pack, off)[0]
                    return key, po, ao, bo, plain, count
        except Exception:
            continue
    return None


def parse_directory(raw: bytes, count: int) -> list[Resource]:
    """解析解密后的目录明文。

    每条: [u32 pathLen][path][u64 offset][u64 size][16B md5][u32 flags]
    注意 count 来自目录块头部，不在明文里。
    """
    p = 0
    out: list[Resource] = []
    for _ in range(count):
        if p + 4 > len(raw):
            break
        nlen = struct.unpack_from("<I", raw, p)[0]
        p += 4
        if not (1 <= nlen <= 16384) or p + nlen + 36 > len(raw):
            break
        path = raw[p:p + nlen].split(b"\x00")[0].decode("utf-8", "replace")
        p += nlen
        off = struct.unpack_from("<Q", raw, p)[0]
        size = struct.unpack_from("<Q", raw, p + 8)[0]
        md5 = raw[p + 16:p + 32]
        flags = struct.unpack_from("<I", raw, p + 32)[0]
        p += 36
        out.append(Resource(path, off, size, md5, flags))
    return out


def find_mapping(z: zipfile.ZipFile, resources: list[Resource], salt: bytes):
    """确定资源名映射方式。返回 (prefix, salt_bytes)。"""
    names = set(z.namelist())
    salt_variants = [salt.decode("latin-1").encode("utf-8"), salt]
    for prefix in ("res://", ""):
        for sv in salt_variants:
            ok = True
            for r in resources[:16]:
                rel = r.path.replace("res://", "", 1) if prefix else r.path
                h = hashlib.sha256((prefix + rel).encode() + sv).hexdigest()
                if "assets/" + h not in names:
                    ok = False
                    break
            if ok:
                return prefix, sv
    raise UnpackError("资源名映射失败：APK 结构与预期不符")


def decrypt_blob(key: bytes, raw: bytes, size: int, md5: bytes) -> bytes:
    """解密单个资源块：40 字节头 [16B md5][8B size][16B IV] + CFB 密文。"""
    if len(raw) < 40:
        raise ValueError("资源块过短")
    declared = struct.unpack_from("<Q", raw, 16)[0]
    iv, ct = raw[24:40], raw[40:]
    pt = Cipher(algorithms.AES(key), modes.CFB(iv)).decryptor().update(ct)
    if len(pt) < declared:
        raise ValueError("明文长度不足")
    pt = pt[:declared]
    if md5 and hashlib.md5(pt).digest() != md5:
        raise ValueError("MD5 校验失败")
    return pt


def analyze(apk_path: str, progress: Progress = _noop) -> UnpackResult:
    """只分析不落盘：返回密钥、资源清单和映射信息。"""
    if not os.path.isfile(apk_path):
        raise UnpackError(f"文件不存在: {apk_path}")
    z = zipfile.ZipFile(apk_path)
    if ENGINE not in z.namelist():
        raise UnpackError(f"APK 缺少 {ENGINE}（仅支持 arm64-v8a）")
    if INDEX not in z.namelist():
        raise UnpackError(f"APK 缺少 {INDEX}（不是加密 Godot 包）")

    progress("读取引擎 SO", 0, 5)
    so = z.read(ENGINE)
    pack = z.read(INDEX)

    progress("静态推导密钥", 1, 5)
    dirs = find_directories(pack)
    if not dirs:
        raise UnpackError("找不到加密目录块")
    result = _verify_key(key_candidates(so), pack, dirs)
    if not result:
        raise UnpackError("密钥推导失败：不支持的密钥方案")
    key, po, ao, bo, raw_dir, count = result

    progress("解析资源目录", 2, 5)
    resources = parse_directory(raw_dir, count)
    if not resources:
        raise UnpackError("资源目录为空")

    progress("匹配资源名映射", 3, 5)
    salt = pack[40:72]
    prefix, sv = find_mapping(z, resources, salt)

    progress("分析完成", 4, 5)
    return UnpackResult(key, resources, prefix, sv, ENGINE)


def extract(apk_path: str, out_dir: str, progress: Progress = _noop) -> tuple[int, int]:
    """完整解包。返回 (成功数, 失败数)。"""
    result = analyze(apk_path, progress)
    z = zipfile.ZipFile(apk_path)
    os.makedirs(out_dir, exist_ok=True)

    total = len(result.resources)
    ok = fail = 0
    for i, r in enumerate(result.resources):
        progress("解密资源", i, total)
        rel = r.path.replace("res://", "", 1) if result.prefix else r.path
        h = hashlib.sha256((result.prefix + rel).encode() + result.salt).hexdigest()
        name = "assets/" + h
        try:
            raw = z.read(name)
            if r.encrypted:
                pt = decrypt_blob(result.key, raw, r.size, r.md5)
            else:
                pt = raw[:r.size]
                if hashlib.md5(pt).digest() != r.md5:
                    raise ValueError("明文 MD5 不符")
            target = os.path.join(out_dir, rel)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "wb") as f:
                f.write(pt)
            ok += 1
        except Exception:
            fail += 1
    progress("解包完成", total, total)
    return ok, fail
