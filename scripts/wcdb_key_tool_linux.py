# First-party Linux counterpart of vendor/wcdb_key_tool_windows.py (MIT, TANGandXUE/wcdb-key-tool).
"""从运行中的 Linux 微信进程内存提取 WCDB 数据库密钥（只读）。

原理与 Windows 版 ``wcdb-key-tool`` 的 4.1+ 路线一致：
1. 定位 ``wechat`` 主进程，用 ``/proc/<pid>/maps`` + ``/proc/<pid>/mem`` 只读内存
   （需要同 uid 且 ``kernel.yama.ptrace_scope`` 允许，通常 0 或 1 的自身进程即可）；
2. 找到 ``com.Tencent.WCDB.Config.Cipher`` 配置名，沿 WCDB 配置表节点
   （node+0x10 名字指针、+0x18 名字长度、+0x28 config 对象指针）走到 CipherConfig；
3. 读取对象内 ``(指针, 长度)`` 形式的 99 字节混淆 blob（明文是 ``x'<64hex密钥><32hex salt>'``），
   用 32 字节循环 XOR 掩码还原（掩码与 Windows 版共用，源自共享的 WCDB 核心；
   也可按明文格式约束自动反推，容忍版本漂移）；
4. 每个候选密钥必须通过数据库第 1 页的 HMAC-SHA512 自检才被接受。

全程只读：不 attach、不注入、不修改微信文件；密钥只在进程内使用，不默认落盘。
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import struct
from pathlib import Path

PAGE_SZ = 4096
KEY_SZ = 32
SALT_SZ = 16
RESERVE_SZ = 80  # IV(16) + HMAC(64)

CONFIG_CIPHER_NAME = b"com.Tencent.WCDB.Config.Cipher"
CONFIG_BLOB_MAX = 1024
HEX_LITERAL_RE = re.compile(r"x'([0-9a-fA-F]{64,192})'")

# 与 Windows 版 wcdb-key-tool 相同的 32 字节循环掩码（MIT，TANGandXUE/wcdb-key-tool）。
# WCDB 核心跨平台同源，Linux 4.1.x 实测同一掩码；掩码失效时走格式反推兜底。
CONFIG_XOR_MASK = bytes.fromhex(
    "d2c7442458020000004889442450488b450048844c2448488944254048584c24"
)

_print = lambda *a, **kw: print(*a, flush=True, **kw)  # noqa: E731


def verify_enc_key(enc_key: bytes, db_page1: bytes) -> bool:
    """用数据库首页 HMAC-SHA512 验证密钥（与 Windows 版同一判据）。"""
    if len(enc_key) != KEY_SZ or len(db_page1) < PAGE_SZ:
        return False
    salt = db_page1[:SALT_SZ]
    mac_key = hashlib.pbkdf2_hmac(
        "sha512", enc_key, bytes(value ^ 0x3A for value in salt), 2, 32)
    expected = hmac.new(
        mac_key, db_page1[SALT_SZ:PAGE_SZ - 64] + struct.pack("<I", 1), hashlib.sha512).digest()
    return hmac.compare_digest(expected, db_page1[PAGE_SZ - 64:])


def collect_db_files(db_dir: str) -> tuple[list, dict]:
    """收集 db_storage 下的 .db 文件及各自的首页 salt。"""
    db_files: list = []
    salt_to_dbs: dict[str, list[str]] = {}
    for root, _dirs, files in os.walk(db_dir):
        for name in files:
            if not name.endswith(".db") or name.endswith("-wal") or name.endswith("-shm"):
                continue
            path = os.path.join(root, name)
            size = os.path.getsize(path)
            if size < PAGE_SZ:
                continue
            with open(path, "rb") as handle:
                page1 = handle.read(PAGE_SZ)
            rel = os.path.relpath(path, db_dir)
            salt = page1[:SALT_SZ].hex()
            db_files.append((rel, path, size, salt, page1))
            salt_to_dbs.setdefault(salt, []).append(rel)
    return db_files, salt_to_dbs


def _wechat_pids() -> list[tuple[int, int]]:
    """返回 (pid, RSS 字节)，按 RSS 降序；只认主进程 wechat。"""
    pids: list[tuple[int, int]] = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            comm = (entry / "comm").read_text().strip()
        except OSError:
            continue
        if comm != "wechat":
            continue
        try:
            statm = (entry / "statm").read_text().split()
            rss = int(statm[1]) * os.sysconf("SC_PAGE_SIZE")
        except (OSError, IndexError, ValueError):
            rss = 0
        pids.append((int(entry.name), rss))
    if not pids:
        raise RuntimeError("wechat 进程未运行，请先登录 Linux 微信")
    pids.sort(key=lambda item: item[1], reverse=True)
    for pid, rss in pids:
        _print(f"[+] wechat PID={pid} ({rss // 1024 // 1024}MB)")
    return pids


def _readable_regions(pid: int) -> list[tuple[int, int, str]]:
    regions = []
    for line in Path(f"/proc/{pid}/maps").read_text().splitlines():
        fields = line.split(None, 5)
        start_s, end_s = fields[0].split("-")
        perms = fields[1]
        name = fields[5] if len(fields) > 5 else "anon"
        if "r" not in perms or name.startswith("[vvar") or name.startswith("[vsyscall"):
            continue
        start, end = int(start_s, 16), int(end_s, 16)
        if end - start > 1024 * 1024 * 1024:  # 超大映射不会持有密钥材料
            continue
        regions.append((start, end, name))
    return regions


def _read_memory(mem_fd: int, addr: int, size: int) -> bytes:
    try:
        return os.pread(mem_fd, size, addr)
    except OSError:
        return b""


def _iter_chunks(mem_fd: int, regions, overlap: int = 0):
    for base, end, name in regions:
        offset = base
        tail = b""
        tail_base = base
        while offset < end:
            chunk = _read_memory(mem_fd, offset, min(4 * 1024 * 1024, end - offset))
            data_base = tail_base if tail else offset
            data = tail + chunk
            if data:
                yield data_base, data
                tail = data[-overlap:] if overlap else b""
                tail_base = data_base + len(data) - len(tail)
            else:
                tail = b""
                tail_base = offset
            offset += 4 * 1024 * 1024


def _decode_config_blob(blob: bytes, salt_hexes: tuple[str, ...] = ()) -> list[str]:
    """还原 Config.Cipher 混淆 blob 中的 x'<key><salt>' 字面量，返回 hex 串候选。"""
    def literals(plain: bytes) -> list[str]:
        try:
            text = plain.decode("ascii")
        except UnicodeDecodeError:
            return []
        return [m.group(1).lower() for m in HEX_LITERAL_RE.finditer(text)]

    def from_salt_hint(data: bytes) -> list[str]:
        """未知掩码兜底：标准布局 x'<64hex><32hex>' 中 salt 段即各库已知 salt，
        32 个 salt 字符恰好反推出 32 字节循环掩码的全部字节。"""
        if len(data) != 99:
            return []
        for salt_hex in salt_hexes:
            for variant in (salt_hex.lower(), salt_hex.upper()):
                mask = [0] * 32
                for index, char in enumerate(variant):
                    mask[(66 + index) % 32] = data[66 + index] ^ ord(char)
                plain = bytes(value ^ mask[i % 32] for i, value in enumerate(data))
                found = literals(plain)
                if found:
                    return found
        return []

    found = literals(blob)
    if found:
        return found
    decoded = bytes(value ^ CONFIG_XOR_MASK[i % 32] for i, value in enumerate(blob))
    found = literals(decoded)
    if found:
        return found
    found = from_salt_hint(blob)
    if found:
        return found
    for single in range(1, 256):
        decoded = bytes(value ^ single for value in blob)
        found = literals(decoded)
        if found:
            return found
    return []


def _scan_memory_raw_key(db_dir: str, keys_file: str) -> dict:
    """扫描运行中微信的内存，返回 {salt_hex: enc_key_hex}（全部经首页 HMAC 验证）。"""
    db_files, salt_to_dbs = collect_db_files(db_dir)
    if not db_files:
        raise RuntimeError(f"在 {db_dir} 未找到可解密的 .db 文件")
    _print(f"找到 {len(db_files)} 个数据库, {len(salt_to_dbs)} 个不同的 salt")

    key_map: dict[str, str] = {}
    remaining = set(salt_to_dbs)
    for pid, _rss in _wechat_pids():
        if not remaining:
            break
        try:
            mem_fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY)
        except OSError as exc:
            _print(f"[WARN] 无法读取 PID={pid} 的内存（{exc}），跳过")
            continue
        try:
            regions = _readable_regions(pid)
            needle_addrs: list[int] = []
            for data_base, data in _iter_chunks(mem_fd, regions):
                pos = data.find(CONFIG_CIPHER_NAME)
                while pos >= 0:
                    needle_addrs.append(data_base + pos)
                    pos = data.find(CONFIG_CIPHER_NAME, pos + 1)
            if not needle_addrs:
                continue
            _print(f"[+] 命中 Config.Cipher 名称 {len(needle_addrs)} 处")

            # 配置表节点：(名字指针, 名字长度) 紧邻出现，节点基址前移 0x10
            patterns = [struct.pack("<Q", addr) + struct.pack("<Q", len(CONFIG_CIPHER_NAME))
                        for addr in needle_addrs]
            node_addrs: set[int] = set()
            for data_base, data in _iter_chunks(mem_fd, regions, overlap=64):
                for pattern in patterns:
                    pos = data.find(pattern)
                    while pos >= 0:
                        node_addrs.add(data_base + pos - 0x10)
                        pos = data.find(pattern, pos + 1)

            for node in sorted(node_addrs):
                if not remaining:
                    break
                node_data = _read_memory(mem_fd, node, 0x50)
                if len(node_data) < 0x30:
                    continue
                config_ptr = struct.unpack_from("<Q", node_data, 0x28)[0]
                obj = _read_memory(mem_fd, config_ptr, 0x120) if config_ptr else b""
                if len(obj) < 0x20:
                    continue
                # CipherConfig 内 (数据指针, 数据长度) 成对出现；99 字节是标准载荷长度
                for offset in range(0, len(obj) - 15, 8):
                    data_ptr = struct.unpack_from("<Q", obj, offset)[0]
                    data_len = struct.unpack_from("<Q", obj, offset + 8)[0]
                    if not (0x10000 <= data_ptr < 0x0000_8000_0000_0000) \
                            or not (32 <= data_len <= CONFIG_BLOB_MAX):
                        continue
                    blob = _read_memory(mem_fd, data_ptr, data_len)
                    if len(blob) != data_len:
                        continue
                    for run in _decode_config_blob(blob, tuple(remaining)):
                        for start in range(0, max(1, len(run) - 63), 32):
                            if start + 64 > len(run):
                                continue
                            enc_key_hex = run[start:start + 64]
                            salt_hex = run[start + 64:start + 96]
                            try:
                                enc_key = bytes.fromhex(enc_key_hex)
                            except ValueError:
                                continue
                            if len(set(enc_key)) < 15:
                                continue
                            targets = [salt_hex] if salt_hex in remaining else list(remaining)
                            for candidate_salt in targets:
                                for rel, _path, _size, s, page1 in db_files:
                                    if s == candidate_salt and verify_enc_key(enc_key, page1):
                                        key_map[candidate_salt] = enc_key_hex
                                        remaining.discard(candidate_salt)
                                        _print(f"[+] verified key material ({rel})")
                                        break
                                if candidate_salt not in remaining:
                                    break
        finally:
            os.close(mem_fd)

    if not key_map:
        raise RuntimeError(
            "未能从微信进程内存提取到密钥。请确认微信已登录、版本为 4.x，"
            "且当前用户可读取 /proc/<pid>/mem（必要时调整 kernel.yama.ptrace_scope 或用 sudo 重试）。")
    _save_results(db_files, salt_to_dbs, key_map, db_dir, keys_file)
    return key_map


def _save_results(db_files: list, salt_to_dbs: dict, key_map: dict, db_dir: str, keys_file: str) -> None:
    """默认不落盘任何密钥材料（keys_saved=false 原则）；保留接口供调用方替换。"""
    return None


def auto_detect_db_dir() -> str | None:
    """优先读运行中微信的 --wechat-files-path，其次常见目录，匹配 <账号>/db_storage。"""
    roots: list[Path] = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            if (entry / "comm").read_text().strip() != "wechat":
                continue
            for arg in (entry / "cmdline").read_bytes().split(b"\0"):
                if arg.startswith(b"--wechat-files-path="):
                    roots.append(Path(arg.split(b"=", 1)[1].decode("utf-8", "replace")))
        except OSError:
            continue
    home = Path.home()
    for fallback in (home / "xwechat_files", home / "Documents" / "xwechat_files"):
        if fallback not in roots:
            roots.append(fallback)

    candidates: list[str] = []
    for root in roots:
        for match in root.glob("*/db_storage"):
            if match.is_dir() and str(match) not in candidates:
                candidates.append(str(match))
    return candidates[0] if candidates else None


if __name__ == "__main__":  # 独立调试入口：只报告覆盖率与密钥指纹，不输出明文密钥
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db-dir", default=None, help="账号目录内的 db_storage")
    args = parser.parse_args()
    db_dir = args.db_dir or auto_detect_db_dir()
    if not db_dir:
        raise SystemExit("未能定位 db_storage，请用 --db-dir 指定")
    result = _scan_memory_raw_key(db_dir, "")
    files, salts = collect_db_files(db_dir)
    print(f"\n密钥覆盖 {len(result)}/{len(salts)} 个库")
    for salt_hex, key_hex in sorted(result.items()):
        for rel, _p, _s, s, _page1 in files:
            if s == salt_hex:
                print(f"  {rel}: key指纹={key_hex[:8]}…")
                break
