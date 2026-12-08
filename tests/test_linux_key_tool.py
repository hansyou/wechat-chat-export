"""Linux 取密钥模块的合成测试：不读取真实微信数据，只验证纯逻辑。"""
import hashlib
import hmac
import struct

import pytest

import wcdb_key_tool_linux as tool

PAGE = 4096


def _encrypted_page1(enc_key: bytes, salt: bytes, fill: bytes = b"\x11") -> bytes:
    """构造带合法首页 HMAC 的合成页，供 verify_enc_key 验证。"""
    page = bytearray(fill * PAGE)
    page[:16] = salt
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, bytes(b ^ 0x3A for b in salt), 2, 32)
    tag = hmac.new(mac_key, bytes(page[16:PAGE - 64]) + struct.pack("<I", 1), hashlib.sha512).digest()
    page[PAGE - 64:] = tag
    return bytes(page)


def _literal(key_hex: str, salt_hex: str, mask: bytes) -> bytes:
    plain = b"x'" + key_hex.encode() + salt_hex.encode() + b"'"
    return bytes(value ^ mask[i % 32] for i, value in enumerate(plain))


def test_verify_accepts_correct_key_and_rejects_other():
    key = bytes(range(32))
    page = _encrypted_page1(key, b"0123456789abcdef")
    assert tool.verify_enc_key(key, page) is True
    assert tool.verify_enc_key(bytes(range(1, 33)), page) is False
    tampered = bytearray(page)
    tampered[100] ^= 0xFF
    assert tool.verify_enc_key(key, bytes(tampered)) is False


def test_decode_blob_with_known_mask():
    key_hex = "a1b2c3d4" * 8
    salt_hex = "00112233445566778899aabbccddeeff"
    blob = _literal(key_hex, salt_hex, tool.CONFIG_XOR_MASK)
    assert tool._decode_config_blob(blob) == [key_hex + salt_hex]


def test_decode_blob_plain_and_uppercase():
    key_hex = "A1B2C3D4" * 8
    salt_hex = "00112233445566778899AABBCCDDEEFF"
    plain = b"x'" + key_hex.encode() + salt_hex.encode() + b"'"
    assert tool._decode_config_blob(plain) == [key_hex.lower() + salt_hex.lower()]


def test_decode_blob_recovers_unknown_mask_from_salt_hint():
    mask = bytes((i * 7 + 1) & 0xFF for i in range(32))
    key_hex = "0f1e2d3c" * 8
    salt_hex = "ffeeddccbbaa99887766554433221100"
    blob = _literal(key_hex, salt_hex, mask)
    assert tool._decode_config_blob(blob) == []
    assert tool._decode_config_blob(blob, (salt_hex,)) == [key_hex + salt_hex]


def test_decode_blob_rejects_garbage():
    assert tool._decode_config_blob(bytes(range(99))) == []
    assert tool._decode_config_blob(b"") == []


def test_collect_db_files_scans_salts_and_skips_small(tmp_path):
    (tmp_path / "message").mkdir()
    page_a = _encrypted_page1(bytes(range(32)), b"salt-a" + b"\x00" * 10)
    page_b = _encrypted_page1(bytes(range(32)), b"salt-b" + b"\x00" * 10)
    (tmp_path / "message" / "message_0.db").write_bytes(page_a)
    (tmp_path / "contact.db").write_bytes(page_b)
    (tmp_path / "tiny.db").write_bytes(b"x")
    (tmp_path / "contact.db-wal").write_bytes(page_b)

    files, salt_to_dbs = tool.collect_db_files(str(tmp_path))
    rels = sorted(rel for rel, _path, _size, _salt, _page1 in files)
    assert rels == ["contact.db", "message/message_0.db"]
    assert sorted(salt_to_dbs) == [page_a[:16].hex(), page_b[:16].hex()]


def test_key_tool_module_api_matches_localaccount_contract():
    # LocalAccount 按这套钩子名替换回调（见 export_wechat.py）
    for name in ("collect_db_files", "_scan_memory_raw_key", "_save_results", "_print",
                 "auto_detect_db_dir", "verify_enc_key"):
        assert callable(getattr(tool, name))
    assert tool._save_results([], {}, {}, "", "") is None
