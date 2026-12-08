"""语音导出的合成测试：SILK 往返、VoiceInfo 关联、导出产物，不读取真实微信数据。"""
import io
import json
import sqlite3
import wave
import zipfile

import pytest

import export_wechat as target
import voice_extract


def make_silk(seconds: float = 0.5, tencent: bool = True) -> bytes:
    """用 pysilk 编码一段合成 PCM，生成 SILK v3 样本。"""
    import math

    import pysilk

    rate = 24000
    frames = bytearray()
    for n in range(int(rate * seconds)):
        value = int(12000 * math.sin(2 * 3.1415926 * 440 * n / rate))
        frames += value.to_bytes(2, "little", signed=True)
    out = io.BytesIO()
    pysilk.encode(io.BytesIO(bytes(frames)), out, rate, rate, tencent=tencent)
    return out.getvalue()


def voice_item(**overrides):
    item = {
        "timestamp": 1767000000, "time": "2026-01-15T09:10:00+08:00",
        "sender": "示例用户", "sender_username": "wxid_target", "sender_local_id": 1,
        "type": "语音", "local_type": "34", "local_id": 7, "server_id": "7",
        "source_database": "synthetic.db", "content": "[语音]",
        "chat_username": "wxid_target",
    }
    item.update(overrides)
    return item


def metadata_one():
    return {"message_count": 1, "forwarded_message_count": 0,
            "range_start_inclusive": "09:00", "range_end_exclusive": "10:00"}


def test_silk_to_wav_roundtrip_with_tencent_header():
    silk = make_silk()
    assert silk.startswith(b"\x02#!SILK_V3") or b"#!SILK_V3" in silk[:16]
    wav, duration_ms = voice_extract.silk_to_wav(silk)
    assert wav[:4] == b"RIFF"
    with wave.open(io.BytesIO(wav)) as handle:
        assert handle.getnchannels() == 1
        assert handle.getframerate() == 24000
        assert handle.getsampwidth() == 2
    assert 400 <= duration_ms <= 600


def test_silk_to_wav_strips_plain_header():
    silk = make_silk(tencent=False)
    assert voice_extract.strip_silk_header(silk) == silk[len(b"#!SILK_V3"):]
    _wav, duration_ms = voice_extract.silk_to_wav(silk)
    assert duration_ms > 0


def test_silk_to_wav_handles_terminator_and_padding():
    """真实微信语音以 00 00 终止块 + 填充结尾，SDK 直接解会报 DEC_PAYLOAD_ERROR。"""
    silk = make_silk() + b"\x00\x00" + b"\x00" * 11
    wav, duration_ms = voice_extract.silk_to_wav(silk)
    assert wav[:4] == b"RIFF"
    assert duration_ms > 0
    normalized = voice_extract.normalize_silk_stream(silk)
    assert normalized == make_silk()  # 终止块与填充被剔除


def test_normalize_silk_stream_rejects_garbage():
    assert voice_extract.normalize_silk_stream(b"not-silk-data") is None


def test_silk_to_wav_rejects_garbage():
    with pytest.raises(voice_extract.VoiceDecodeError):
        voice_extract.silk_to_wav(b"\x00\x01\x02\x03not-silk")
    with pytest.raises(voice_extract.VoiceDecodeError):
        voice_extract.silk_to_wav(voice_extract.SILK_HEADERS[0] + b"\x00" * 32)


def test_parse_voice_duration_ms():
    assert voice_extract.parse_voice_duration_ms('<msg><voicemsg voicelength="2345"/></msg>') == 2345
    assert voice_extract.parse_voice_duration_ms("<msg/>") is None


def voice_database(rows):
    con = sqlite3.connect(":memory:")
    con.row_factory = sqlite3.Row
    con.execute("CREATE TABLE Name2Id(user_name TEXT)")
    con.execute("INSERT INTO Name2Id VALUES('wxid_target')")   # rowid 1
    con.execute("INSERT INTO Name2Id VALUES('wxid_other')")    # rowid 2
    con.execute("CREATE TABLE VoiceInfo(chat_name_id INTEGER, local_id INTEGER, "
                "create_time INTEGER, voice_data BLOB)")
    for chat_name_id, local_id, create_time, data in rows:
        con.execute("INSERT INTO VoiceInfo VALUES(?,?,?,?)", (chat_name_id, local_id, create_time, data))
    return con


def test_voice_index_joins_by_chat_and_local_id_with_create_time():
    con = voice_database([
        (1, 7, 100, b"voice-a"),
        (1, 7, 200, b"voice-b"),   # 同分片 local_id 复用场景
        (2, 7, 100, b"other-chat"),
    ])
    index = voice_extract.build_voice_index(con, {"wxid_target"})
    assert voice_extract.lookup_voice(index, "wxid_target", 7, 100) == b"voice-a"
    assert voice_extract.lookup_voice(index, "wxid_target", 7, 200) == b"voice-b"
    assert voice_extract.lookup_voice(index, "wxid_target", 7, 300) is None
    assert voice_extract.lookup_voice(index, "wxid_other", 7, 100) is None  # 不在目标会话


def test_voice_index_absent_table_is_empty():
    con = sqlite3.connect(":memory:")
    con.row_factory = sqlite3.Row
    assert voice_extract.build_voice_index(con, {"wxid_target"}) == {}


def test_export_keeps_json_and_voice_only_in_zip(tmp_path):
    silk = make_silk()
    metadata = metadata_one()
    txt, bundle = target.write_exports(
        tmp_path / "export", metadata, [voice_item(_voice_silk=silk)])
    report = target.validate_exports(txt, bundle)
    # 导出目录只有 TXT、ZIP、验证报告；JSON 与语音不重复落盘
    assert sorted(p.name for p in txt.parent.iterdir()) == ["聊天记录.txt", "聊天记录.zip", "验证报告.json"]
    assert report["status"] == "passed"
    assert report["voice_files_exported"] == 1
    assert report["voice_unavailable_count"] == 0
    with zipfile.ZipFile(bundle) as archive:
        names = archive.namelist()
        assert sorted(names) == ["voice/20260115_091000_示例用户_7.wav", "聊天记录.json"]
        wav = archive.read("voice/20260115_091000_示例用户_7.wav")
        assert wav[:4] == b"RIFF" and len(wav) > 44
        entry = json.loads(archive.read("聊天记录.json"))["messages"][0]
        assert entry["voice_status"] == "exported"
        assert entry["voice_file"] == "voice/20260115_091000_示例用户_7.wav"
        assert entry["voice_file"] in txt.read_text(encoding="utf-8")
        assert "_voice_silk" not in entry
    assert metadata["voice_files_exported"] == 1
    assert report["bundle_file"] == "聊天记录.zip"
    assert report["zip_sha256"] and report["zip_bytes"] > 0


def test_export_marks_missing_and_failed_voice(tmp_path):
    missing = voice_item(local_id=1)
    broken = voice_item(local_id=2, _voice_silk=b"\x02#!SILK_V3" + bytes(64))
    metadata = {"message_count": 2, "forwarded_message_count": 0,
                "range_start_inclusive": "09:00", "range_end_exclusive": "10:00"}
    txt, bundle = target.write_exports(tmp_path / "export", metadata, [missing, broken])
    report = target.validate_exports(txt, bundle)
    assert report["voice_files_exported"] == 0
    assert report["voice_unavailable_count"] == 2
    with zipfile.ZipFile(bundle) as archive:
        data = json.loads(archive.read("聊天记录.json"))
        statuses = sorted(entry["voice_status"] for entry in data["messages"])
        assert statuses == ["decode_failed", "missing_cache"]
        failed = next(e for e in data["messages"] if e["voice_status"] == "decode_failed")
        assert failed["voice_file"].endswith(".silk")  # 失败时保留原始 SILK
        assert failed["voice_file"] in archive.namelist()


def test_bundle_without_voice_still_contains_json(tmp_path):
    item = {"timestamp": 1, "time": "2026-01-15T09:10:00+08:00", "sender": "甲",
            "type": "文字", "local_type": "1", "local_id": 1, "server_id": "1",
            "source_database": "s.db", "content": "正文"}
    metadata = {"message_count": 1, "forwarded_message_count": 0,
                "range_start_inclusive": "09:00", "range_end_exclusive": "10:00"}
    txt, bundle = target.write_exports(tmp_path / "export", metadata, [item])
    assert target.validate_exports(txt, bundle)["status"] == "passed"
    with zipfile.ZipFile(bundle) as archive:
        assert archive.namelist() == ["聊天记录.json"]


def test_validate_rejects_missing_bundle(tmp_path):
    item = {"timestamp": 1, "time": "2026-01-15T09:10:00+08:00", "sender": "甲",
            "type": "文字", "local_type": "1", "local_id": 1, "server_id": "1",
            "source_database": "s.db", "content": "正文"}
    metadata = {"message_count": 1, "forwarded_message_count": 0,
                "range_start_inclusive": "09:00", "range_end_exclusive": "10:00"}
    txt, bundle = target.write_exports(tmp_path / "export", metadata, [item])
    bundle.unlink()
    with pytest.raises(ValueError, match="打包文件"):
        target.validate_exports(txt, bundle)
