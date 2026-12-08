# 开发笔记（AGENTS）

项目定位：Windows/Linux 双平台的微信聊天记录导出（含语音 WAV 与 ZIP 打包）与可视化查看，同时作为 skill 供 AI 结构化调用。

技术细节、踩坑与开发工作流记录。使用方法与部署见 `README.md`，运行参数见 `references/operation.md`。

## 结构速览

- `scripts/export_wechat.py`：主流程（选会话、查询、格式化、导出、打包 zip、回读校验）
- `scripts/chat_catalog.py`：会话目录与名称解析（纯 Python，跨平台）
- `scripts/voice_extract.py`：语音提取（VoiceInfo 索引、SILK→WAV、时长解析）
- `scripts/wcdb_key_tool_linux.py`：Linux 取密钥（本项目维护）
- `viewer/index.html`：微信风格查看器（单文件、零依赖；ZIP 解析用 `DecompressionStream`，语音气泡播放）
- `scripts/vendor/`：第三方模块（来源见 `THIRD_PARTY.md`），含 Windows 取密钥 `wcdb_key_tool_windows.py`
- `scripts/vendor/wal_snapshot.py`、`crypto_backend.py`：WAL 快照与 AES 后端（跨平台）
- `tests/`：合成测试，**不读取真实微信数据**

## 取密钥算法（两平台同源）

微信 4.x 用 WCDB（SQLCipher 4）加密 `db_storage` 下所有 `.db`，每库独立 32 字节 enc_key，salt 在库首页前 16 字节。密钥不落盘，只在运行中的微信进程内存里。

1. 找进程：Windows `tasklist` 找 `Weixin.exe`；Linux 扫 `/proc/*/comm == "wechat"`（主进程，按 RSS 降序）。
2. 读内存：Windows `OpenProcess` + `ReadProcessMemory`；Linux 直接 `pread /proc/<pid>/mem`（无需 attach；受 `kernel.yama.ptrace_scope` 约束）。
3. 找 `com.Tencent.WCDB.Config.Cipher` 配置名 → WCDB 配置表节点布局：`node+0x10` 名字指针、`node+0x18` 名字长度、`node+0x28` config 对象指针（Linux 4.1.x 实测与 Windows 一致）。
4. CipherConfig 对象内 `(数据指针, 数据长度)` 成对出现，标准载荷 99 字节 = `x'<64hex key><32hex salt>'` 的 XOR 混淆。
5. XOR 掩码 32 字节循环：`d2c74424…`（常量取自 wcdb-key-tool，MIT，见 `THIRD_PARTY.md`）。WCDB 核心跨平台同源，Linux 4.1.x 实测同一掩码；掩码失效时可按明文格式约束（位置 0/1 为 `x'`、其余 hex、结尾 `'`）自动反推，`scripts/wcdb_key_tool_linux.py` 已带兜底。
6. 判据唯一：候选密钥必须通过数据库首页 HMAC-SHA512 自检（`mac_key = PBKDF2-HMAC-SHA512(enc_key, salt^0x3A, 2轮)`，页 1 校验范围 `[16, 4096-64)` + 页号）。不通过就丢弃，绝不猜测。

## 踩坑记录

- **4.1.x 内存里没有 `x'…'` 明文密钥串**（Windows 4.1.10+、Linux 4.1.x 都一样），老式暴力扫描必然落空，必须走 Config.Cipher 对象路线。
- Linux 微信数据目录从运行进程的 `--wechat-files-path=` 参数读最可靠（实测为 `~/xwechat_files`，与 Windows 的 `Documents\xwechat_files` 布局相同）。
- wxid 目录名带 4 位设备后缀（如 `wxid_xxx_6d63`），归属账号时需剥掉后缀（`export_wechat.py` 的 `own_username` 处理）。
- 语音本体不在文件系统：Windows 4.1.12/13 实测在 `message/media_*.db` 的 `VoiceInfo.voice_data`（SILK v3，头 `\x02#!SILK_V3`），关联键 `chat_name_id`（媒体库 `Name2Id.rowid`）+ `local_id` + `create_time` 消歧（`local_id` 跨分片会重复）。**Linux 4.1.x 已实测一致**（2026-12）：无媒体消息的账号没有 `media_*.db`，首条语音到达后 `message/media_0.db` 随即出现；`message_resource.db` 的 `MessageResourceInfo/Detail` 是另一套媒体索引，与语音提取无关。
- 语音转码用 BSD 的 `silk-python`（pysilk）：ffmpeg 无 SILK 解码器，pilk 是 GPL 不用。**真实微信语音以 `00 00` 终止块 + 填充结尾，直接喂 SDK 会报 `DEC_PAYLOAD_ERROR`**（2026-12 实战 79% 语音因此误判失败），需按 `[u16 长度][帧]` 走帧块、剔除终止块后重新拼流再解（`voice_extract.normalize_silk_stream`）。
- 媒体被微信清理很常见：语音/图片/视频都可能只剩部分缓存，导出必须如实标注（`voice_status`），不造假文件。
- 真实数据的合并转发 XML 有三类边角（2026-12 实战、17 万条消息命中）：XML 1.0 非法字符引用（控制字符）、游离裸 `&`/`<`、正文含 `\r\n`。解析按「原样 → 清洗非法字符 → 转义游离标记」三级兜底，仍失败的单条标注 `forwarded_status=parse_failed` 保留 `source_content`，不中止整体导出。TXT 写入必须 `newline="\n"` 禁换行翻译、校验回读必须 `newline=""` 精确比对，否则含 `\r\n` 的正文会被通用换行归一成假失败。
- 导出目录按内容日期命名（`会话名_YYYYMMDD[-YYYYMMDD]`，同名自动加序号），只落 `聊天记录.txt`/`聊天记录.zip`/`验证报告.json`；JSON 与语音只存在于 ZIP 内。改产物布局要同步 `viewer/index.html` 与文档。
- 系统 Python 可能缺 `venv`/`pip` 或被 PEP 668 锁定：一律走 uv，不改系统环境。
- 运行产物（密钥、聊天内容、导出文件）一律留在本地临时/用户目录，不入库（`.gitignore` 已覆盖）。

## 开发工作流

```bash
bash scripts/setup.sh --with-tests   # uv 建环境 + 合成测试
.venv/bin/python -B scripts/export_wechat.py --list-chats '关键字'
```

- 改代码后必须跑合成测试；涉及取密钥的改动要在真实微信环境做一次端到端冒烟（`--list-chats` + 小时间窗导出）。
- 依赖走 `pyproject.toml` + `uv.lock`（已不用 requirements*.txt）：新增 `uv add <包>`、移除 `uv remove <包>`，改版本后 `uv lock`；`setup.sh`/`setup.ps1` 内部即 `uv sync`。
- 查看器（`viewer/index.html`）无构建步骤：改动后用 node 抽取 `<script>` 做语法检查，并用真机导出的 `聊天记录.zip` 验证 ZIP 解析；UI 观感需人工在浏览器确认。语音为**按需加载**（ZIP 条目点击时才解压、文件夹模式读惰性 File 句柄，LRU 只留最近 16 条），超过 200 MB 的 ZIP 拒绝导入并提示解压——语音多的会话 WAV 包可达数 GB，别把整包塞进内存。
- 探测/逆向类一次性脚本放 `/tmp/opencode`，不进仓库。
- 已验证环境：Windows 微信 4.1.6.46；Linux 微信 4.1.x（x86-64，`ptrace_scope=0`，2026-12）。
