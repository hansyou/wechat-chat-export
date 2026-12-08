"""从微信 4.x 的媒体库提取语音（SILK v3）并转为 WAV。

存储位置（Windows 4.1.12/13 实测，Linux 4.1.x 待真机核对）：
- 语音本体在 ``message/media_*.db`` 的 ``VoiceInfo.voice_data``，SILK v3 封装；
- 关联键：``chat_name_id``（媒体库 ``Name2Id`` 的 rowid，即会话 username）+ ``local_id``；
  ``local_id`` 仅在单个消息分片内唯一，二次定位需带 ``create_time`` 消歧。
- 消息 XML ``<voicemsg voicelength="毫秒">`` 提供时长；媒体被微信清理时无缓存数据，
  如实标注，不生成假文件。

解码使用 BSD 许可的 silk-python（pysilk）；ffmpeg 无 SILK 解码器，pilk 为 GPL 不采用。
"""
from __future__ import annotations

import io
import re
import struct
import wave

SILK_HEADERS = (b"\x02#!SILK_V3", b"#!SILK_V3")
SAMPLE_RATE = 24000
VOICE_LENGTH_RE = re.compile(r'voicelength="(\d+)"')


class VoiceDecodeError(RuntimeError):
    """语音封装无法识别或解码失败。"""


def strip_silk_header(payload: bytes) -> bytes:
    """去掉腾讯 SILK v3 封装头（``\\x02#!SILK_V3`` 或 ``#!SILK_V3``）。"""
    for header in SILK_HEADERS:
        if payload.startswith(header):
            return payload[len(header):]
    index = payload.find(b"#!SILK_V3")
    if 0 <= index <= 16:
        return payload[index + len(b"#!SILK_V3"):]
    raise VoiceDecodeError("未知的语音封装（未找到 SILK_V3 头）")


def normalize_silk_stream(payload: bytes) -> bytes | None:
    """规范化 SILK 流：保留文件头与帧块序列，去掉 0 长度终止块与尾部填充。

    真实微信语音以 ``00 00`` 终止块 + 填充结尾，SILK SDK 解到 0 长度包会报
    DEC_PAYLOAD_ERROR（2026-12 实战：17 万条消息中 79% 语音因此误判解码失败）。
    """
    for header in SILK_HEADERS:
        if payload.startswith(header):
            head_len = len(header)
            break
    else:
        return None
    out = bytearray(payload[:head_len])
    pos = head_len
    while pos + 2 <= len(payload):
        size = struct.unpack_from("<H", payload, pos)[0]
        if size == 0 or pos + 2 + size > len(payload):
            break
        out += payload[pos:pos + 2 + size]
        pos += 2 + size
    return bytes(out) if len(out) > head_len else None


def silk_to_wav(payload: bytes) -> tuple[bytes, int]:
    """SILK v3 → WAV（24 kHz 单声道 16 bit）。返回 (wav 字节, 时长毫秒)。"""
    import pysilk  # 延迟导入：无语音导出时不强制依赖

    error: Exception | None = None
    frames = b""
    for candidate in (normalize_silk_stream(payload), payload):
        if not candidate:
            continue
        pcm = io.BytesIO()
        try:
            pysilk.decode(io.BytesIO(candidate), pcm, SAMPLE_RATE)
        except Exception as exc:  # pysilk 抛 SilkError
            error = exc
            continue
        frames = pcm.getvalue()
        if frames:
            break
        error = VoiceDecodeError("SILK 解码结果为空")
    if not frames:
        raise VoiceDecodeError(f"SILK 解码失败: {error}")
    duration_ms = len(frames) // 2 * 1000 // SAMPLE_RATE
    wav = io.BytesIO()
    with wave.open(wav, "wb") as handle:
        handle.setnchannels(1)
        handle.setsampwidth(2)
        handle.setframerate(SAMPLE_RATE)
        handle.writeframes(frames)
    return wav.getvalue(), duration_ms


def parse_voice_duration_ms(xml_text: str) -> int | None:
    """从消息 XML 的 <voicemsg voicelength="毫秒"> 提取时长。"""
    match = VOICE_LENGTH_RE.search(xml_text or "")
    return int(match.group(1)) if match else None


def build_voice_index(con, wanted_usernames: set[str]) -> dict[tuple[str, int], list[tuple[int | None, bytes]]]:
    """读取 VoiceInfo 建立 {(会话 username, local_id): [(create_time, voice_data)]}。

    仅保留目标会话；无 VoiceInfo 表（媒体未缓存或库结构不同）时返回空字典。
    """
    table = con.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND lower(name)='voiceinfo'"
    ).fetchone()
    if table is None:
        return {}
    columns = {row[1].lower(): row[1] for row in con.execute(f'PRAGMA table_info("{table[0]}")')}
    required = {"voice_data", "chat_name_id", "local_id"}
    if not required <= set(columns):
        return {}

    names: dict[int, str] = {}
    has_names = con.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND lower(name)='name2id'"
    ).fetchone()
    if has_names:
        for row in con.execute("SELECT rowid, user_name FROM Name2Id"):
            names[int(row[0])] = row[1]

    time_col = columns.get("create_time", "")
    select_time = f"m.{time_col}" if time_col else "NULL"
    index: dict[tuple[str, int], list[tuple[int | None, bytes]]] = {}
    query = (
        f'SELECT m.{columns["chat_name_id"]}, m.{columns["local_id"]}, {select_time}, '
        f'm.{columns["voice_data"]} FROM "{table[0]}" m'
    )
    for chat_name_id, local_id, create_time, data in con.execute(query):
        username = names.get(int(chat_name_id))
        if username is None or username not in wanted_usernames or not data:
            continue
        key = (username, int(local_id))
        index.setdefault(key, []).append(
            (int(create_time) if create_time is not None else None, bytes(data)))
    return index


def lookup_voice(index: dict, username: str, local_id: int, create_time: int) -> bytes | None:
    """按 (会话, local_id, create_time) 精确取语音；缺失或无法消歧时返回 None。"""
    entries = index.get((username, local_id)) or []
    if not entries:
        return None
    exact = [data for ts, data in entries if ts == int(create_time)]
    if exact:
        return exact[0]
    if len(entries) == 1 and entries[0][0] is None:
        return entries[0][1]
    return None
