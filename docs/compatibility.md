# `rwget` 与 C 版 Wget 1.20.3（`patched-socks5h`）基线及兼容矩阵

`rwget` 是用 **Rust 重写的 Wget**，在兼容 GNU Wget 1.20.3 的基础上，新增了原版不具备的**原生 SOCKS5/SOCKS5H 代理**、**多文件并行下载（`--jobs`）**、**单文件多连接分段（`--segments`）**、**落盘前 SHA-256 校验（`--sha256`）**与 **HTTP/2 / HTTP/3（`--http-version`）**能力。Windows 的 `wget.exe` 和 Linux 的 `wget` 都支持 `socks5://`（本机解析目标域名）和 `socks5h://`（代理解析目标域名）。[查看命令示例](../README.zh-CN.md)。

本文档记录 `rwget` 的独立行为基线与命令行/配置/补丁兼容清单。参考基线取自只读维护分支 `wget-1.20.3`（Windows x64 MinGW-w64 构建），`rwget` 在构建和运行时不依赖、不调用、不链接旧版二进制或代码。

> 状态约定：仅经过对应里程碑自动化测试验证的项才可标为 `已实现`；未实现或尚未对照验证的项一律标为 `计划中`。

## 当前平台与验证范围

| 平台 | 编译目标 | 本机验证 |
| --- | --- | --- |
| Windows x86_64 | `x86_64-pc-windows-gnu` | `scripts/verify.ps1` 检查 PE、DLL、文件哈希和隔离下载 |
| Linux x86_64 | `x86_64-unknown-linux-gnu` | `python3 scripts/verify-linux.py` 检查 ELF 架构和隔离下载 |
| Linux ARM64 | `aarch64-unknown-linux-gnu` | 同上，在 ARM64 主机上编译和运行 |

三个平台使用相同的 HTTP、FTP、SOCKS5、SOCKS5H、WARC 和续传实现。[持续集成](../.github/workflows/ci.yml) 在各目标主机执行常规测试并验证发布版。原 C 版对照属于额外的 Windows 验证。

- Linux 使用 glibc 和系统 CA 证书，优先读取 `$HOME/.wgetrc` 作为默认用户配置。可用 `WGETRC` 显式指定用户配置文件，或用 `SYSTEM_WGETRC` 指定系统配置。默认不会读取 `/etc/wgetrc`。
- 为方便在不同平台间复制镜像，自动生成的文件名均遵循可移植字符限制。Windows 按 UTF-16 单元计长，Linux 按 UTF-8 字节计长。Linux 的 `-O /dev/null` 消费完整响应，`-O -` 输出至标准输出。
- Linux 上新建的 Cookie、HSTS 和续传状态文件仅允许所有者读写。FTP 的 `--preserve-permissions` 在 Linux 上保留读写执行位，在 Windows 上映射为只读属性。

## Windows 初始交付范围（M0–M8）与历史基线

`rwget 0.1.0` 已完成 M0–M7 全部里程碑实现及 M8（M8a–M8d）独立代码审核整改与回归验证，覆盖 Windows x64 日常 HTTP/HTTPS、`http://`/`socks5://`/`socks5h://` 代理、FTP/FTPS、递归镜像与离线改写、WARC/1.0 归档、时间戳及高级 TLS（不覆盖、不调用、不分发原 C 版 `wget.exe`）：

| 阶段 | 已验证能力摘要 | 验证入口 |
| --- | --- | --- |
| **M0 基线与退出码** | 锁定 GNU 工具链 `1.97.1-x86_64-pc-windows-gnu`，实现 `0..=8` 退出码模型与多任务聚合；冻结 6 组 C 版隔离基线样本并通过常规/对照回归 | `tests/smoke.rs`, `tests/baseline.rs`, `tests/fixtures/compat/` |
| **M1 传输、TLS 与代理** | `reqwest 0.12.28` + `tokio` + `rustls/ring` 流式 HTTP/HTTPS；Windows 系统根证书库；HTTP 正向/CONNECT、`socks5://`（本地 DNS + 原域名 SNI）与 `socks5h://`（`ATYP=0x03` 零本地 DNS）均零直连回退与零明文密码泄露 | `tests/transport.rs` |
| **M2 参数、配置与路由** | GNU-Wget 兼容有序 CLI 解析、`--config`/`--no-config`/`-e`、Windows 配置优先级（`SYSTEM_WGETRC`、`WGETRC`、`$HOME\.wgetrc`、`<exe_dir>\wget.ini`）、每跳路由重算、`no_proxy` 与代理凭据优先级 | `tests/cli.rs`, `tests/config.rs` |
| **M3 日常下载与落盘** | 相对/绝对重定向链与跨源凭据剥离、Windows 安全命名与保留设备名防御、同目录独占临时文件原子提交、`-O`/`-O -`/`-P`/`-nc`/`--spider`/`-q`/`-v`/`-nv`/`--header`/`-U`/`--referer` | `tests/download.rs`, `tests/baseline.rs` |
| **M4 断点续传与容错** | 安全 `-c` 续传（`Range` + RFC 9110 `If-Range`、`.rwget.part`/`.rwget.state`、严格 `206`/`200`/`416` 校验）、`-t`/`--waitretry`/`--retry-connrefused`/`--retry-on-http-error`、`-T`/分项无进展超时与 `--limit-rate` | `tests/resume.rs`, `tests/retry.rs` |
| **M5 Cookie/Web/批处理** | 会话与 Netscape Cookie（内置静态 Mozilla PSL 拒绝公共后缀）、UTS #46 IDNA 与 Unicode 路径、HSTS 升级与原子缓存、源站 Basic/Digest（MD5/SHA-256）认证与代理隔离、`--post-data`/`--post-file`、`--compression`、`--ca-certificate`/`--no-check-certificate`、多 URL 与 `-i` 批处理 | `tests/web.rs`, `tests/batch.rs` |
| **M6 独立打包与交付** | 暂存校验后生成同哈希 `dist\wget.exe`、`dist\wget-socks5h.exe` 与 `dist\SHA256SUMS.txt`；PE32+ 导入表仅含 Windows OS 系统 DLL；在排除开发工具 `PATH` 的独立沙箱及含中文和空格的干净副本中全部通过，并通过本机 `http://` 与 `socks5h://` 代理下载校验 | `scripts/package.ps1`, `scripts/verify.ps1` |
| **M7a FTP/FTPS** | 异步 FTP/FTPS（`PASV`/`EPSV`/`PORT`/`EPRT`、Unix/DOS 列表与安全 HTML 索引、glob/符号链接/权限、`-c` 续传、显式/隐式 FTPS、`PBSZ`/`PROT P/C` 与 TLS 会话复用、HTTP 正向代理与 SOCKS5/5H 严格拒绝退出 `8`），5 组冻结样本通过 C 版对照 | `tests/ftp.rs`, `tests/fixtures/m7a/` |
| **M7b 递归镜像与改写** | BFS 递归（`-r`/`-m`/`-l`/`-p`/`-k`/`-K`/`--convert-file-only`/`-E`/目录结构/过滤规则/`robots.txt`/HTML+CSS 字节级提取与离线改写/`--delete-after`/零写盘递归 `--spider`/`-i -F -B`/递归 FTP），3 组冻结样本通过 C 版对照 | `tests/mirror.rs`, `tests/fixtures/m7b/` |
| **M7c WARC 与其余选项** | WARC/1.0（多段 GZIP/无压缩、分卷、CDX 索引与 `revisit` 去重、SHA-1 Base32 摘要、元数据与日志归档）、`-N` 时间戳、`--trust-server-names`/`--content-disposition`/`--content-on-error`/`--save-headers`/`--backups`/`--method`/`--start-pos`、`-o`/`-a`/`-d`/`-b`/`-w`/`-Q`/`--bind-address`/`-4`/`-6`/`.netrc`/`--ask-password`/`--use-askpass`、统一 Rustls 高级 TLS（mTLS、`--ca-directory`、`--crl-file`、`--pinnedpubkey`、`--secure-protocol`、`--ciphers`），3 组冻结样本通过 C 版对照 | `tests/archive.rs`, `tests/fixtures/m7c/` |
| **M8 审核整改与加固** | M8a–M8d 修复 6 项独立审核缺陷及复审发现的同类问题：HTTP/FTP-代理 206 及直接 FTP `REST` 验证器/`SIZE`/`MDTM`/超发冲突拦截、HTTP `-N -c` 防拼接；FTP `LIST` UTC/缺年跨界与 RFC 3659 `MDTM` 时间戳（含 `-m`/`-m -nd`/`-N`/glob/FTPS/HTTP 代理）；`--delete-after`/`-A`/`-R`/`robots.txt`/`-O` 既有文件与用户目录保护；`--start-pos` O(1) `200 OK` 前缀跳过与绝对偏移重试（HTTP+FTP）；`--method=HEAD`/`204`/`304` RFC 9110 无正文语义；WARC 大重定向/错误响应完整流式归档、`WARC-Truncated`、CDX 转义/防误去重/非孤立请求与 FTP 代理/REST 归档；递归 FTP 代理门控、组合短参数 `-qe` 与含空格 URL 凭据脱敏、全路径 `--backups`/`--unlink` 对齐 | `tests/resume.rs`, `tests/retry.rs`, `tests/ftp.rs`, `tests/mirror.rs`, `tests/batch.rs`, `tests/archive.rs` |

- **兼容边界诚实声明**：下表第 2 节登记了参考 C 版 `wget --help` 的全部 151 个 CLI 选项及 13 项维护分支补丁/交付行为，**但不宣称与 GNU Wget 1.20.3 在所有边界场景下 100% 行为等价**。其中已通过自动化测试验证的项标明阶段与用例；属于现代安全/Windows 平台差异或兼容限定项（如 `--local-encoding`/`--remote-encoding` 仅做编码名校验并告警、不执行 `iconv` 转码；`--restrict-file-names` 在 Windows 上恒强制保留非法字符与控制字符保护；`--regex-type` 统一使用纯 Rust 线性 `regex` 引擎；`--progress=bar:force|noscroll` 与 FTP 传输进度/速率显示范围等）均在 1.4–1.10 节及对应表格行明示。
- **打包与交付验证脚本**：使用 [`scripts/package.ps1`](../scripts/package.ps1) 生成并校验本地 `dist\` 产物；使用 [`scripts/verify.ps1`](../scripts/verify.ps1) 执行 100% 离线哈希核对、PE32+ 系统 DLL 导入审计与剥离开发工具 `PATH` 后的独立 EXE 回归。构建步骤见[中文介绍](../README.zh-CN.md)，依赖许可见 [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md)。

## 1. C 参考基线快照

| 项目 | 实测基线值 |
| --- | --- |
| 参考源码分支与提交 | `main` @ `42896b8ff6f3bf4ee31f652410bb80a0889d0078` |
| 参考二进制 | `dist\wget.exe`（Windows x64） |
| `dist\wget.exe` SHA-256 | `B102715F6FC11E8D6F5D1DA91A737AFFFAF612205F1C9195CD52D56A63430085` |
| 版本头（`--no-config --version`） | `GNU Wget 1.20.3 built on mingw32.` |
| 编译特性标记 | `-cares +digest -gpgme +https +ipv6 +iri +large-file -metalink -nls -ntlm +opie +psl +ssl/openssl` |
| Compile 元数据 | `x86_64-w64-mingw32-gcc patched-socks5h` |
| Link 元数据 | `openssl static zlib static iri idn2 static psl static windows-root-ca patched-socks5h` |
| 本地维护补丁（`PATCHES.md`） | `socks5://`（本机 DNS）与 `socks5h://`（代理解析 DNS）、默认端口 `1080`、免认证与账密认证、仅允许 HTTP/HTTPS 目标；静态 IRI/IDN（`libidn2`）；静态 PSL（`libpsl`）；Windows 系统根证书库（`windows-root-ca`） |

### 1.1 M0a 实测基础 CLI 行为快照

| 场景 | 旧版 `dist\wget.exe` 实测结果 | `rwget` 预期与当前状态 |
| --- | --- | --- |
| `--no-config --version` / `-V` | stdout 输出 GNU Wget 版本与编译信息，stderr 为空，退出码 `0` | stdout 输出 `rwget <version>` 并标明 Rust 重写（不冒充 GNU Wget），stderr 为空，退出码 `0`（已实现，M0a） |
| `--no-config --help` / `-h` | stdout 输出完整帮助文本，stderr 为空，退出码 `0` | stdout 输出简洁用法说明，stderr 为空，退出码 `0`（已实现，M0a） |
| `--no-config`（无 URL） | stdout 为空，stderr 输出 `wget: missing URL` 与用法提示，退出码 `1` | stdout 为空，stderr 输出 `wget: missing URL` 与用法提示，退出码 `1`（已实现，M0a） |
| 未知开关（如 `--no-such-flag`） | stdout 为空，stderr 输出用法（若未知开关位于 `--no-config` 之前还会输出 `unknown option`），退出码 `2` | stdout 为空，stderr 明确输出无法识别的选项及用法提示，退出码 `2`（已实现，M0a；M0b 通过 `tests/baseline.rs::rwget_matches_frozen_invalid_option_fixture` 对照冻结样本） |

### 1.2 退出码基线表（`src/exits.h` & `src/exits.c`）

| 退出码 | C 常量 | `rwget::error::WgetExitCode` | 含义与归类规则（参考 `src/exits.c`） |
| --- | --- | --- | --- |
| `0` | `WGET_EXIT_SUCCESS` | `Ok` | 无错误（`RETROK`） |
| `1` | `WGET_EXIT_GENERIC_ERROR` | `GenericError` | 通用错误；直接退出场景（如缺少 URL、冲突开关、显式 `WGETRC` 不可读）及仅出现 `WGET_EXIT_UNKNOWN` 时的最终映射 |
| `2` | `WGET_EXIT_PARSE_ERROR` | `ParseError` | 命令行选项解析错误、未知选项、`--config` 指定文件错误、`.wgetrc`/`.netrc` 语法错误 |
| `3` | `WGET_EXIT_IO_FAIL` | `FileIoError` | 文件 I/O 错误（`FOPENERR`、`FOPEN_EXCL_ERR`、`FWRITEERR`、`WRITEFAILED`、`UNLINKERR`、`CLOSEFAILED`、`FILEBADFILE`） |
| `4` | `WGET_EXIT_NETWORK_FAIL` | `NetworkError` | 网络故障（`NOCONERROR`、`HOSTERR`、`CONSOCKERR`、`CONERROR`、`CONSSLERR`、`CONIMPOSSIBLE`、`FTPRERR`、`FTPINVPASV`、`READERR`、`TRYLIMEXC`） |
| `5` | `WGET_EXIT_SSL_AUTH_FAIL` | `SslVerifyError` | SSL/TLS 证书校验失败（`VERIFCERTERR`） |
| `6` | `WGET_EXIT_SERVER_AUTH_FAIL` | `AuthError` | 服务端认证失败（`AUTHFAILED`、`FTPLOGINC`、`FTPLOGREFUSED`） |
| `7` | `WGET_EXIT_PROTOCOL_ERROR` | `ProtocolError` | 协议错误（`HEOF`、`HERR`、`ATTRMISSING`） |
| `8` | `WGET_EXIT_SERVER_ERROR` | `ServerError` | 服务端错误响应及代理/范围错误（`WRONGCODE`、`PROXERR`、`RANGEERR`、`CONTNOTSUPPORTED`、`GATEWAYTIMEOUT` 等）；注：代理握手网络中断可能落入 `4`，须按基线样本区分 |

多 URL 聚合规则（`inform_exit_status` / `get_exit_status`）：多个任务按最小非零已知退出码优先保留；未分类错误（内部哨兵 `WGET_EXIT_UNKNOWN`）会被任意已知错误 `3..=8` 覆盖，仅在无其他已知错误时映射为 `1`。

### 1.3 M0b 冻结 C 版基线样本摘要（`tests/fixtures/compat/`）

M0b 通过隔离临时目录副本（拷贝 `RWGET_REFERENCE` 至临时 `bin\wget.exe`，清空宿主机代理与配置环境变量）和仅监听 `127.0.0.1:0` 的回环 HTTP / SOCKS5 测试桩，实测并冻结了 C 版 6 组只读基线样本（常规回归仅校验只读样本；带 `RWGET_REFERENCE` 时由 `cargo test --locked --test baseline -- --ignored --nocapture` 显式复核）：

| 冻结样本文件 | 子场景 | C 版实测退出码 | 关键观测事实 | 自动化对照用例 |
| --- | --- | --- | --- | --- |
| `success_download.json` | `success_download` | `0` | HTTP 200 GET `/payload.bin`，落盘 `payload.bin`（4096 字节，SHA-256 `8ef1b9e7ba9144439aaa6df053dc1992ae08e0abbf84441bb411497b6e617574`），源站请求 `1` 次，stdout 为空（`rwget` 已在 M3 常规回归中通过一致校验） | `tests/baseline.rs::c_reference_baseline_1_success_download`、`tests/baseline.rs::rwget_matches_frozen_success_download_fixture` |
| `not_found_404.json` | `not_found_404` | `8` (`ServerError`) | HTTP 404 GET `/missing.bin`，源站请求 `1` 次，工作目录无文件落盘，stdout 为空（`rwget` 已在 M3 常规回归中通过一致校验） | `tests/baseline.rs::c_reference_baseline_2_not_found_404`、`tests/baseline.rs::rwget_matches_frozen_not_found_404_fixture` |
| `invalid_option.json` | `invalid_option` | `2` (`ParseError`) | `--no-such-flag` 退出 `2`，stdout 为空，stderr 非空，无网络与落盘（`rwget` 已在常规回归中通过一致校验） | `tests/baseline.rs::c_reference_baseline_3_invalid_option`、`tests/baseline.rs::rwget_matches_frozen_invalid_option_fixture` |
| `config_conflict.json` | `config_conflict_flags` / `config_missing_file` / `config_missing_wgetrc` | `1` / `2` / `1` | `--no-config --quiet --verbose` 退出 `1`；`--config=<缺失文件>` 退出 `2`；`WGETRC=<缺失文件>` 退出 `1`；三者均无 stdout、无落盘、无源站请求（`rwget` 已在 M2 常规回归中全项通过一致校验） | `tests/baseline.rs::c_reference_baseline_4_config_conflict`、`tests/baseline.rs::rwget_matches_frozen_config_conflict_fixture` |
| `proxy_refused.json` | `http_proxy_refused_403` / `socks5_proxy_refused_rep_05` / `socks5_proxy_closed_handshake` | `8` / `4` / `4` | HTTP 代理返回 `403` 归 `ServerError`（`8`）；SOCKS5H 返回 `REP=0x05` 与握手中断均归 `NetworkError`（`4`）；三者源站请求均为 `0` 且无落盘（`rwget` 已在 M3 常规回归中全项通过一致校验） | `tests/baseline.rs::c_reference_baseline_5_proxy_refused`、`tests/baseline.rs::rwget_matches_frozen_proxy_refused_fixture` |
| `socks5h_remote_domain.json` | `socks5h_remote_domain` | `0` | `-e use_proxy=on -e http_proxy=socks5h://127.0.0.1:<port> http://download.invalid/payload.bin` 发送 `ATYP=0x03`、`download.invalid:80`，代理映射至回环源站并原样下载 `payload.bin`（SHA-256 一致，源站请求 `1` 次；`rwget` 已在 M3 常规回归中通过一致校验） | `tests/baseline.rs::c_reference_baseline_6_socks5h_remote_domain`、`tests/baseline.rs::rwget_matches_frozen_socks5h_remote_domain_fixture` |

### 1.4 M3 刻意安全差异与落盘语义说明

对照 C 版 Wget 1.20.3 源码实测核对后，M3 在以下边界保留明确记录的安全增强或一致性差异：

1. **`-O FILE` 原子临时文件提交（与 C 版提前截断差异）**：C 版在 `src/main.c:2001` 发起网络请求前即调用 `fopen(opt.output_document, "wb")`（见 `tests/Test-O-nonexisting.px`），即使服务端返回 `404` 或网络中断，也会创建空文件或截断已有目标文件。`rwget` 改为仅在收到 `2xx` 响应后于目标同目录打开独占（`create_new(true)`）临时文件 `.rwget.tmp.*` 流式写入，仅在完整落盘后关闭句柄并原子替换目标文件；任何 `404`/`401`/网络截断/I/O 错误均清理临时文件并**完整保留既有目标文件**。
2. **`-nc` 搭配已有 `-O FILE` 的退出码**：C 版在默认文件名模式下遇到已有文件跳过并退出 `0`（`src/http.c:4507`），但在 `-nc -O <已有文件>` 时于 `src/main.c:1693` 直接退出 `1`（`WGET_EXIT_GENERIC_ERROR`）。`rwget` 统一语义：无论默认文件名还是 `-O FILE`，`-nc` 遇到已存在文件均不发起网络请求、原样保留文件并退出 `0`；`-nc -O -` 正常流式写往 stdout。
3. **重定向默认文件名**：对齐 C 版 `src/http.c:4502` 与 `testenv/Test-redirect.py`，在未启用 `--trust-server-names`（M7c）时默认采用**初始 URL** 路径末段命名，防止远端跳转篡改本地文件名。
4. **Windows 文件名与目录安全**：默认派生文件名剥离查询串与片段、解码有效 UTF-8（保留中文等 Unicode 文件名），将路径分隔符（`/`、`\`）、Windows 非法字符（`< > : " | ? *`）及控制字符替换为 `_`，剥离尾部点号和空格，并对 Windows 保留设备名（`CON`/`PRN`/`AUX`/`NUL`/`COM1..9`/`LPT1..9`，含扩展名前缀）加 `_` 前缀，同时校验最终路径严格位于目标目录内。

### 1.5 M4 断点续传、重试与限速安全设计说明

对照 C 版 Wget 1.20.3（`src/http.c`、`src/init.c`、`src/retr.c`、`src/connect.c`、`src/exits.c`）实测与源码核对后，M4 在保持 CLI/配置兼容的同时强化了数据完整性与安全边界：

1. **禁止未完成文件冒充完整文件（Sidecar 暂存设计）**：
   - 未启用 `-c` 时，传输中途断连且耗尽重试会删除同目录 `.rwget.tmp.*`，绝不在 `<target>` 留下截断文件。
   - 启用 `-c` 时，中途断连后刷新并关闭句柄，将已验证的进度保存到 `<target>.rwget.part` 与原子写入的 `<target>.rwget.state`（仅记录脱敏后的 URL、已写字节数、预期总长、强 ETag 与 `Last-Modified`，**绝不持久化任何账密或认证头**），`<target>` 本身在完整提交前不会被创建或破坏。
   - 首次收到 Ctrl+C（Linux 另含 `SIGTERM`/`SIGHUP`）时保存进度，再以平台的中断状态退出；第二次立即退出。传输约 1 秒后写入首个检查点，此后约每 5 秒更新一次；进程被强制结束后，`.rwget.part` 中超出 `.rwget.state` 记录的尾部会被截掉再续传。另一进程正在写入的 `.rwget.part` 不会被接管（见 `tests/interrupt.rs`）。
2. **RFC 9110 `If-Range` 与无验证器旧文件风险**：
   - 有强 ETag（`"..."`）时优先发送 `If-Range: "<etag>"`；弱 ETag（`W/"..."`）绝不发送于 `If-Range`，若存在 `Last-Modified` 则退回使用 `Last-Modified`。
   - 若不存在有效 sidecar 但磁盘已有非空 `<target>`（如其他工具或 C 版留下的截断文件），`rwget -c` 兼容 C 版行为发送 `Range: bytes=N-` 且不附带 `If-Range`，并在验证 `206` 头后通过同目录暂存副本续写再原子替换，避免故障时破坏原文件。**已知风险**：当无验证器的旧文件对应的远端资源已发生内容变更、且服务端仍返回长度匹配的 `206` 时，HTTP 协议无法在无验证器前提下感知前 `N` 字节差异；若怀疑源站已更新，请移除旧文件或不使用 `-c` 重新下载。
3. **严格的 `206`、`200` 与 `416` 处理（M4 + M8a/M8d 安全增强）**：
   - `206 Partial Content`：严格解析所有 `Content-Range` 头（`headers.get_all` 拒绝多头冲突），校验 `start == expected_remote_offset`、`total == expected_total`（若已知）、`Content-Length == end - start + 1`（若存在）、**资源验证器冲突检查**（写入/合并前拒绝强 ETag 变更、降级弱/畸形 ETag、多头冲突，以及省略 `ETag` 时的 `Last-Modified` 冲突，同时兼容无验证器的合法 `206`）以及实收字节数一致；任何冲突返回非重试 `ServerError`（`8`），原样保全既有文件与原始 sidecar（`merge_from_headers` 绝不覆写已有验证器）。同样覆盖跨进程 `-c`、进程内重试与 FTP-over-HTTP 代理 `206`。
   - `-N -c` / `-m -c` 防拼接与响应头命名一致性：当 `-N` 与 `-c` 同时命中已有本地文件时，先执行 `HEAD` 时间戳校验（遇 `405`/`501` 退回带 `If-Modified-Since` 的无 `Range` `GET`）。如果 `HEAD` 确认需要下载（如远端较新或长度不同），HTTP 和 FTP HTTP 代理随后的 `GET` 均不再自动添加 `If-Modified-Since`，避免本地短文件因 `304` 被保留。仅在验证器匹配且已知长度无冲突时才复用暂存进度。`-c` 搭配 `--trust-server-names`/`--content-disposition`/`-E` 在目标路径变更时禁止跨文件拼接，并将失败 sidecar 持久化至解析后的目标目录。
   - `200 OK`：服务端忽略 `Range` 或 `If-Range` 未命中时，**一律从字节 0 写入全新同目录临时文件**并在校验完整后替换 `<target>`，绝不采用 C 版 `http.c:1705/4250` 的跳过拼接或 `restval >= contlen` 误判完成逻辑。
   - `416 Range Not Satisfiable`：仅当 `Content-Range: bytes */<total>` 中 `total == remote_offset`、`expected_total` 一致（若已知）**且**本地存有强验证器（强 ETag 或 `Last-Modified`）并在 `416` 响应头或单次确认 `HEAD` 请求中完全匹配（且无冲突头）时，才按 `--backups`/`--unlink` 与 `--use-server-timestamps` 规则提交文件并退出 `0`；否则保留原件/sidecar 不动，向 stderr 输出重新下载提示并退出 `8`（`ServerError`）。
4. **重试、默认状态码与 `-O -` 保护**：
   - 默认值对齐 C 版 `src/init.c`：`tries = 20`、`read_timeout = 900s`、`waitretry = 10s`（线性退避 `min(attempt, waitretry)`）。
   - 默认可重试 HTTP 状态码对齐 C 版 `src/http.c:4377`：仅 `504 Gateway Timeout` 默认自动重试，`403`/`404`/`429`/`500`/`502`/`503` 均不默认重试，需通过 `--retry-on-http-error` 显式指定（校验 `100..=599`，非法值退出 `2`）。**轻量差异**：HTTP 状态重试耗尽时 `rwget` 保留最终 `ServerError`（`8`），而 C 版 `http_loop` 落回 `TRYLIMEXC`（`4`）；网络故障耗尽均为 `NetworkError`（`4`）。
   - 永不重试 `ParseError`（2）、`FileIoError`（3）、`SslVerifyError`（5）、`AuthError`（6）、`ProtocolError`（7）、取消操作，以及 `-O -` 向 stdout 写出任意字节后的断连（防止标准输出重复拼接）。`-t 0` 无限重试在 `--waitretry=0` 时强制 `50ms` 下限退避并支持取消，杜绝 CPU 忙等。
   - `--read-timeout` 按单块无进展空闲时长（含响应头等待）判定，且 `--limit-rate` 限速休眠严格位于读取超时之外，避免限速误触发读超时。

### 1.6 M5 Cookie/PSL、IDNA/HSTS、源站认证、POST、压缩与批处理差异说明

对照 C 版 Wget 1.20.3（`src/cookies.c`、`src/iri.c`、`src/hsts.c`、`src/http.c`、`src/retr.c`、`src/html-url.c`、`src/main.c`）与 RFC 6265 / RFC 6797 / RFC 7616 / RFC 9110 核对后，M5 在纯 Rust 零原生运行库约束下记录如下边界与安全差异：

1. **Cookie 端口作用域与 PSL（RFC 6265 + 静态 Mozilla PSL）**：
   - 使用纯 Rust `psl` crate 内置完整 Mozilla Public Suffix List，拒绝任何公共后缀（ICANN 与 Private，如 `com`/`co.uk`/`com.cn`/`org`/`net`/`github.io`）作为 `Set-Cookie` 显式 `Domain` 或 Netscape 域级条目；允许 `localhost` 及 IPv4/IPv6 回环地址的 host-only Cookie。
   - 遵循标准 RFC 6265 语义：Cookie 按 `(domain, path, name)` 与 `Secure`/`host_only` 匹配（不按端口隔离，同时在读取旧版 Netscape 文件时兼容剥离可选 `:port` 后缀）；而 C 版 `cookies.c:783` 会对非 80/443 端口的 host-only Cookie 附加端口限制。
   - `--save-cookies` 采用同目录临时文件原子提交；Netscape 加载/保存完整支持 `#HttpOnly_` 前缀、过期过滤与 `--keep-session-cookies`。
2. **IDNA/IRI 与 `--local-encoding`/`--remote-encoding` 边界**：
   - Windows 上命令行参数天然以 UTF-16 (`args_os`) 传入并规范化为 UTF-8；默认启用 UTS #46 IDNA 将 Unicode 域名转为小写 ASCII Punycode（`xn--...`）供 SOCKS5H（`ATYP=0x03`）、HTTP CONNECT、TLS SNI/SAN 校验与 `no_proxy` 匹配使用，路径在传输层 UTF-8 百分号编码、落盘时解码为合法 Unicode 文件名。
   - `--local-encoding`/`--remote-encoding` 按 C 版 `check_encoding_name` 校验编码名合法性并原生支持 UTF-8；不引入 `iconv` 原生库进行遗留非 UTF-8 字符集转码（传入非 UTF-8 编码名时，非静默模式会在 stderr 打印一次明确告警并继续按 UTF-8 透传，不会静默假装已转码）。
3. **HSTS 缓存持久化增强**：
   - 对齐 C 版 `hsts.c` 端口映射规则（默认端口 `80` 映射至 `443`，显式非 80 端口原样保留）及 `.wget-hsts` 制表符格式；仅在 HSTS 状态实际变更（`dirty == true`）时原子写盘，且仅接受已校验 TLS 的 `https://` 非 IP 响应头。
   - **修复 C 版边界**：当 `max-age=0` 删除最后一条 HSTS 记录导致内存表为空时，`rwget` 仍按 `dirty == true` 原子写回已清空的数据库文件（C 版 `hsts.c:540` 因 `hash_table_count > 0` 判断会漏写删除结果）。
4. **源站认证与凭据隔离**：
   - 源站凭据优先级：`--http-user`/`--http-password` > `--user`/`--password` > URL 内嵌 `user:pass`（作为兜底）；严格与 `--proxy-user`/`--proxy-password` 隔离，跨源重定向剥离 `Authorization` 且绝不把源站 A 的凭据带往源站 B。
   - `401 Unauthorized` 同时解析多条与单行多质询 `WWW-Authenticate`，支持 Basic 与 Digest（`MD5`、`MD5-sess`、`SHA-256`、`SHA-256-sess`、`qop="auth"`、`opaque` 与 RFC 2069 无 `qop`），优先选择 Digest（SHA-256 > MD5 > Basic），失败退出 `6`。
5. **`-i FILE` 缺失文件、`--ca-certificate` 与多 URL `-O FILE`**：
   - `-i FILE` 缺失或不可读时，`rwget` 明确返回 `FileIoError`（`3`）而不会静默成功（C 版 `get_urls_file` 打开失败后返回 `NULL` 且 `main.c` 误退 `0`）。
   - `--ca-certificate=FILE` 缺失或不可读在建连前即返回 `FileIoError`（`3`），非法或空 PEM 包返回 `SslVerifyError`（`5`）（C 版忽略 `SSL_CTX_load_verify_locations` 返回值至握手阶段才报错）。
   - 多 URL 搭配 `-O FILE` 时按输入顺序逐个安全暂存并拼接至单一原子临时文件，至少一个 URL 成功时提交，全部失败时原样保留已有目标文件。

### 1.7 M7a FTP/FTPS 实现与差异说明

对照 C 版 Wget 1.20.3（`src/ftp.c`、`src/ftp-ls.c`、`src/retr.c`、`src/exits.c`）与 RFC 959 / RFC 2428 / RFC 4217 核对后，M7a 零新增外部 crate（升格已锁定的 `tokio-rustls`/`rustls-pki-types`/`rustls-native-certs`）实现完整异步 FTP/FTPS 引擎，记录以下边界与刻意差异：

1. **SOCKS5/5H 协议门控对齐 C 版（含递归 FTP 与 `--follow-ftp`）**：`ftp://` 与 `ftps://` 在直连单文件、glob、目录列表及递归 `LIST`/`--follow-ftp` 全路径均经 `proxy::route_for` 校验，遇到 `socks5://` 或 `socks5h://` 代理时在任何 DNS/网络连接或文件写入前即返回 `WgetExitCode::ServerError`（`8`，对齐 C 版 `PROXERR`），零代理连接、零源站连接、绝不回退直连；`ftp_proxy`/`FTP_PROXY`/`FTPS_PROXY` 指向 `http://`/`https://` 代理时按 HTTP 正向代理转发（支持 `-N`/`304`/`HEAD`、`-S`、`--no-cache`、`--header`、`--referer`、`--save-headers`、`--start-pos`、`-c` 验证器检查与 WARC 归档；递归 FTP 遇 HTTP 代理时按 HTTP 递归链路处理，绝不绕过代理直连源站）。
2. **`AUTH TLS` 遭拒时的退出码**：未启用 `--ftps-fallback-to-ftp` 且服务端拒绝 `AUTH TLS` 时，`rwget` 返回明确的 `ProtocolError`（`7`）而非 C 版未归类 `FTPNOAUTH`（`WGET_EXIT_UNKNOWN` → `1`）。
3. **断点续传（`-c`）、`--start-pos` 与防版本拼接（M7a + M8b/M8d）**：支持 `SIZE` 已完成提交（遵守 `--backups`/`--unlink`/`--use-server-timestamps`）、`REST N` + `.rwget.part`/`.rwget.state` 脱敏暂存（持久化 `MDTM` 验证器）与 `REST` 越界拒绝（退出 `8`）；断线重试与跨进程 `-c` 均校验 `SIZE` 变更、`MDTM` 冲突以及 `REST` 后超发上界，防止不同版本静默拼接或误提交截断副本；`--start-pos` 断线重试按 `remote_base_offset + bytes_written` 发送正确 `REST`。如果没有可靠总长，`REST` 后的 `150` 可能报告文件总长或本次剩余长度。程序在收到成功完成回复后按这两种含义校验字节数，不将有歧义的长度写入续传状态。
4. **FTP/FTPS 时间戳检查（M8a + M8d）**：支持 Unix `Mon DD YYYY`/`Mon DD HH:MM[:SS]`（含跨月/跨年 +1 天 UTC+ 容错回滚）、ISO `YYYY-MM-DD HH:MM[:SS]` 与 DOS `MM-DD-YY[YY] HH:MM[AM|PM]` `LIST` UTC 时间戳解析，结合 RFC 3659 `MDTM`；递归 `-m`/`-r -N` 对明确未更新的常规文件零重连快跳（不发送 `RETR`），边界精度/缺时间戳回退 `MDTM`；只有远端时间不晚于本地且文件长度已知并相等时才跳过。缺少时间或长度时重新下载，`-N -c` 仅在暂存数据的时间与总长均获确认时才续传，且单文件 `LIST` 回退绝不误用符号链接自身 inode 大小/时间；下载完成后按 `--use-server-timestamps`（默认开启，先写 `mtime` 再设只读权限）设置本地时间。
5. **Windows 平台文件语义与进度范围**：`--no-retr-symlinks` 在 Windows 上跳过远端符号链接（不创建特权/危险的本地符号链接）；`--preserve-permissions` 将 UNIX 属主写权限位（`0o200`）映射为 Windows NTFS 只读属性（`readonly = (mode & 0o200) == 0`，且 `-m` 重跑时允许对既有只读文件完成时间戳跳过）；HTTP `302` 重定向至 `ftp://` 仍保持拦截（`ProtocolError` `7`）；另说明 `--progress`/`--show-progress`/`--report-speed` 当前仅作用于 HTTP/HTTPS 传输日志，FTP/FTPS 保留标准结果摘要。

### 1.8 M7b 递归镜像、robots.txt 与离线改写说明

对照 C 版 Wget 1.20.3（`src/recur.c`、`src/convert.c`、`src/res.c`、`src/html-url.c`、`src/css-url.c`）实现 BFS 递归引擎与字节跨度级 HTML/CSS 解析改写，记录如下细节与差异：

1. **正则引擎（`--accept-regex` / `--reject-regex` / `--regex-type`）**：离线引入纯 Rust `regex` crate（线性时间有限自动机，免疫 ReDoS），接受 `posix` 与 `pcre` 类型并提前校验正则语法（非法或 PCRE 回溯/环视语法返回退出码 `2`）。
2. **`robots.txt`、`--delete-after` 与 `-A`/`-R` 既有文件保护（M7b + M8a/M8d）**：按 `(scheme, host, port)` 源站缓存 `/robots.txt`（每源站至多请求一次），同时将 `wget` 与 `rwget` 视为精确 `User-agent` 优先于 `*`；递归 `--spider`、`--delete-after`、`-nc` 及既有只读 `robots.txt` 场景均在内存抓取 `robots.txt`，绝不覆盖或误删用户既有 `robots.txt`（同时保留 `FileIoError` 与取消错误传播）。`--delete-after` 与 `-A`/`-R` 过滤仅清理本次下载实际新建或替换的文件，绝不删除任何被跳过（HTTP `304`、`HEAD` 时间戳跳过、`-nc`、FTP `-N`/`-m` 跳过、`-c` 已完整既有文件、多 URL 递归缓存命中）的既有文件。清理空目录时只删除本批次成功创建的目录，遇到既有目录或输出根目录即停止。显式 `-O subdir/file` 保留父目录。**刻意安全差异**：原 C 版 Wget 1.20.3 在 `-N --delete-after`（`304`）下保留已有文件，但在 `-nc --delete-after` 下会因 `http.c:4507` 上游缺陷误删已有文件；`rwget` 在两种场景下均安全保留既有文件。
3. **Windows 目录树安全与查询串命名**：层次化路径（`-x`/`-r`/`-m`/`-p`）对每个目录段与文件名执行 Windows 非法字符、尾部点号/空格、`..`/`.` 及保留设备名（`CON`/`NUL`/`COM1`..`LPT9`）净化并校验严格落于输出根目录内；非默认端口使用 `host+port`，递归/层次模式下查询串编码为 `file@query` 防止同路径不同参数互相覆盖。
4. **`-m`（`--mirror`）与 `-N`**：`-m` 同步开启 `-r`、无限深度、目录结构、保留 `.listing` 与 `-N` 时间戳校验（已在 M7c 完成全链路闭环）。

### 1.9 M7c WARC 归档、时间戳、高级 TLS 与其余选项差异说明

对照 C 版 Wget 1.20.3（`src/warc.c`、`src/http.c`、`src/openssl.c`、`src/netrc.c`、`src/init.c`）与 ISO 28500 / RFC 6266 / RFC 9110 核对后，M7c 零新增外部 crate（升格已锁定的 `ring` 与 `x509-parser`）补齐其余全部 56 项 CLI 选项，记录如下设计边界与刻意差异：

1. **WARC/1.0 严格二进制精度、完整流式归档与脱敏（M7c + M8c/M8d）**：
   - 所有 WARC 临时文件与分卷均以严格二进制模式读写，`Content-Length` 精确匹配 ISO 28500（修复上游 C 版在 Windows 文本模式 `warc_tempfile()` 下 `warcinfo` 的 CRLF 字节数偏差）；
   - 仅在非 WARC 模式下保留 `16 KiB`/`2 s` 快速排空限制；启用 WARC 时对大型重定向（`301`/`302`/`303`/`307`/`308`）、`401`/`403`/`404`/`416`/`500`、chunked、`--content-on-error`、post-header `-nc`、FTP-over-HTTP 代理与直接 FTP `REST` 续传均按完整 `read_timeout` 无界流式归档（Hyper 解分块响应自动剥离逐跳 `Transfer-Encoding` 头以保持摘要与实体自洽）；
   - 遇断连/超时/I/O 错误时按 ISO 28500 标注 `WARC-Truncated: disconnect|time|unspecified|length`，在 CDX `k` 列输出 `-` 且禁止截断/无正文（`HEAD`/`204`/`304`）/局部 `206` 记录触发或污染 `revisit` 去重，并按最小非零退出码优先级传播错误（`FileIoError` `3` 优先于 `NetworkError` `4`/`AuthError` `6`/`ServerError` `8`）；
   - 完整收到 `206` 声明的分段后，下一段请求不会导致上一条记录被标为断线。使用 `--ignore-length` 时，若实收正文短于有效的 `Content-Length`，仍标记归档截断并排除去重。WARC 响应头、CDX 和 `-S` 日志中的 `Location` 均去除嵌入的用户名和密码。
   - 延迟写入 `WARC-Type: request` 至收到响应头之后（连接/TLS/代理失败绝不留孤立请求记录，POST/PUT 请求自动补齐内层 `Content-Length`），且 `request` 与其 `WARC-Concurrent-To` `response` 恒落于同一分卷；
   - `warcinfo`、`request`、`wget_arguments.txt` 与 CDX 严格脱敏 `Authorization`/`Proxy-Authorization`/`Cookie`/`Set-Cookie`、组合短参数 `-qe password=...`、含空格 URL 密码及 CDX 重定向凭据，并对 CDX `a`/`m`/`r`/`g` 字段转义空白防止含空格 `--warc-file` 列错位。
2. **现代 Rustls TLS 安全边界（`--secure-protocol`、`--ciphers`、`--random-file`）**：统一通过 `TlsConfig::build_rustls_client_config` 同时驱动 HTTP/HTTPS（`reqwest::use_preconfigured_tls`）与 FTPS，完整支持 mTLS 客户端证书/私钥、`--ca-directory`、`--crl-file` 吊销校验与 `--pinnedpubkey` SPKI SHA-256 校验。因现代 Rustls 仅支持 TLS 1.2/1.3，`--secure-protocol` 遇到已废弃的 `SSLv2`/`SSLv3`/`TLSv1`/`TLSv1_1` 时明确返回 `SslVerifyError`（`5`）绝不降级；`--ciphers` 匹配 Rustls 套件及常见 OpenSSL TLS 1.2/1.3 别名，零匹配时退出 `5`；`--random-file` 校验文件可读性（缺失退出 `3`）并始终采用系统 CSPRNG（`ring::rand::SystemRandom`）。
3. **Windows 安全文件名限制（`--restrict-file-names` 与 `--content-disposition`）**：`--restrict-file-names` 解析并校验 `unix`/`windows`/`nocontrol`/`ascii`/`lowercase`/`uppercase` 组合（非法值退出 `2`），其中 `ascii`/`lowercase`/`uppercase` 实时作用于落盘命名，而 `unix`/`windows`/`nocontrol` 作为 CLI 兼容参数接受，在 Windows 平台上绝不放宽路径穿越、非法字符（`< > : " | ? *`）、控制字符（`0x00..=0x1F, 0x7F`）与保留设备名（`CON`/`NUL`/`COM1`..`LPT9`）保护；`--content-disposition` 支持 RFC 6266/5987 `filename*=` 优先解析，同时强制剥离服务端路径前缀并执行同目录边界校验。
4. **`--ignore-length` 与 Hyper 帧边界**：遇到服务端声明过大 `Content-Length` 而提前 EOF 时按正常流结束保存已收字节；若服务端发送字节超出较小 `Content-Length`，底层 Hyper 仍按 RFC 9112 帧边界止读。
5. **Windows 后台模式（`-b` / `--background`）**：通过 `CREATE_NO_WINDOW`（`0x08000000`）拉起自身无窗口子进程，精准剔除 `-b`/`--background`/`-e background=on`（同时保护如 `-O -b` 等参数值）并注入 `--no-background` 防递归保护与唯一 `wget-log[.N]`，向 stdout 打印 PID 与日志路径后退出 `0`。
6. **`--start-pos` 与 `--method=HEAD`/`204`/`304` 语义（M8b）**：
   - `--start-pos` 明确拆分远端基偏移、本地有效输出字节与远端总长：遇 `200 OK` 忽略 `Range` 时以 O(1) 内存流式跳过前缀（文件、`-O -`、`--save-headers` 仅跳过正文不跳过响应头、chunked、WARC 仍保留原始响应）；遇 `206` 严格校验 `Content-Range` 且断线重试按 `start_pos + bytes_written` 计算远端绝对位置（HTTP 与 FTP 均适用，不复制 C 版重复输出缺陷）；与 `-c` 同用时按 C 版 `main.c:1766` 告警并禁用 `-c`；初始 `--start-pos` 遇 `416` 返回明确 `ServerError`（`8`，较 C 版误报“已完成”退 `0` 更一致）。
   - `--method=HEAD` 与 `204 No Content` 严格遵循 RFC 9110 无正文语义（不将 `Content-Length` 当作必须接收的正文长度、不误触发重试或 gzip 解压错、不创建文件、`-O -` 输出为空、退出 `0`，且允许 `--method=HEAD --warc-file` 归档）；未带 `-N` 的 `304 Not Modified` 对齐 C 版返回 `ServerError`（`8`）且不创建文件。

---

## 2. 选项与补丁行为兼容矩阵

下表覆盖 `dist\wget.exe --no-config --help` 的全部 12 个分类（共 151 个命令行选项），并单列维护分支补丁、配置文件查找、Windows 交付行为及 rwget 扩展选项。

### 2.1 Startup（启动）

| 选项 | 别名 | 输入 | 旧版结果 | 目标阶段 | 自动化用例 | 差异与状态 |
| --- | --- | --- | --- | --- | --- | --- |
| `--version` | `-V` | 无 | 输出 GNU Wget 版本、特性与版权信息，退出 0 | M0 | `tests/smoke.rs::version_outputs_rwget_and_exits_zero` | 已实现 (M0a)；刻意输出 `rwget <version>` 与 Rust 重写声明，不冒充官方 GNU Wget |
| `--help` | `-h` | 无 | 输出完整帮助信息到 stdout，退出 0 | M0 | `tests/smoke.rs::help_outputs_usage_and_exits_zero` | 已实现 (M0a–M7c)；输出全部已支持选项分组帮助 |
| `--background` | `-b`, `--no-background` (反义) | 无 | 启动后转入后台并将输出重定向到 `wget-log` | M7c | `tests/archive.rs` | 已实现 (M7c)；Windows `CREATE_NO_WINDOW` 分离子进程、自动分配唯一 `wget-log[.N]` 并打印 PID，保护 `-O -b` 等参数值 |
| `--execute` | `-e` | `COMMAND` | 按出现顺序执行 `.wgetrc` 风格指令（覆盖先前配置） | M2 | `tests/cli.rs`, `tests/config.rs` | 已实现 (M2)；严格遵循出现顺序与 C 版去连字符/下划线命名规则及布尔校验（`on`/`off`/`yes`/`no`/`1`/`0`）；空值或注释行返回退出码 `2` |

### 2.2 Logging and input file（日志与输入文件）

| 选项 | 别名 | 输入 | 旧版结果 | 目标阶段 | 自动化用例 | 差异与状态 |
| --- | --- | --- | --- | --- | --- | --- |
| `--output-file` | `-o` | `FILE` | 将日志覆写到 `FILE` | M7c | `tests/archive.rs` | 已实现 (M7c)；覆写重定向全部日志至 `FILE`（不污染 `-O -` stdout），打开失败退出 `3` |
| `--append-output` | `-a` | `FILE` | 将日志追加到 `FILE` | M7c | `tests/archive.rs` | 已实现 (M7c)；追加重定向全部日志至 `FILE`，与 WARC 日志同步采集 |
| `--debug` | `-d`, `--no-debug` (反义) | 无 | 输出详细调试信息（未编译调试支持时打印忽略提示） | M7c | `tests/archive.rs` | 已实现 (M7c)；输出脱敏路由/请求/TLS/重定向/重试诊断，严格禁止明文密码与认证头 |
| `--quiet` | `-q` | 无 | 静默模式，关闭所有日志与进度输出（与 `-v` 冲突退出 1） | M3 | `tests/baseline.rs::rwget_matches_frozen_config_conflict_fixture`, `tests/cli.rs`, `tests/download.rs` | 已实现 (M2/M3)；下载成功、404 与 `-qO-` 下 stderr 均零输出，与 `-v` 冲突退出 `1` |
| `--verbose` | `-v` | 无 | 详细输出模式（默认），日志写到 stderr | M3 | `tests/baseline.rs`, `tests/cli.rs`, `tests/download.rs` | 已实现 (M2/M3)；脱敏状态/进度与错误严格输出到 stderr，绝不污染 stdout |
| `--no-verbose` | `-nv` | 无 | 关闭详细输出与进度条，仅输出简要结果和错误到 stderr | M3 | `tests/cli.rs`, `tests/download.rs` | 已实现 (M2/M3)；单行脱敏摘要与错误写往 stderr，不影响 `-O -` stdout 载荷 |
| `--report-speed` | 无 | `TYPE` | 按指定单位（如 `bits`）显示传输速率 | M7c | `tests/archive.rs` | 已实现 (M7c，HTTP/HTTPS)；接受 `bits`（非法退出 `2`）以 `b/s`/`Kb/s`/`Mb/s` 显示速率；FTP/FTPS 保持标准结果摘要 |
| `--input-file` | `-i` | `FILE` | 从本地或外部文件按行读取 URL 依次下载（支持 `-`） | M5 | `tests/batch.rs`, `tests/mirror.rs` | 已实现 (M5/M7b)；支持本地文件、`-i -` 标准输入与 `-F`/`-B` HTML 链接提取，先 CLI URL 后文件行严格顺序执行；**差异**：缺失/不可读 `-i FILE` 明确退出 `3`（`FileIoError`，C 版误退 `0`） |
| `--force-html` | `-F` | 无 | 将 `-i` 输入文件按 HTML 解析提取链接 | M7b | `tests/mirror.rs` | 已实现 (M7b)；支持 `-i FILE -F` 与 `-i - -F` 及 `.wgetrc` `force_html`，按 HTML 提取链接下载 |
| `--base` | `-B` | `URL` | 为 `-i -F` 中的相对链接指定基准 URL | M7b | `tests/mirror.rs` | 已实现 (M7b)；解析相对链接并在 `Debug` 日志中脱敏凭据 |
| `--config` | 无 | `FILE` | 预扫描并加载指定配置文件；文件缺失或解析错误退出 2 | M2 | `tests/baseline.rs::rwget_matches_frozen_config_conflict_fixture`, `tests/cli.rs`, `tests/config.rs` | 已实现 (M2)；仅加载首个 `--config=FILE`（跳过 `SYSTEM_WGETRC` 与默认用户配置），缺失或语法错退出 `2`，支持非 UTF-8 Windows 路径 |
| `--no-config` | 无 | 无 | 跳过所有配置文件，但保留环境变量代理 | M2 | `tests/baseline.rs::rwget_matches_frozen_config_conflict_fixture`, `tests/cli.rs`, `tests/config.rs` | 已实现 (M2)；跳过全部配置文件（含缺失 `WGETRC` 与错误 `SYSTEM_WGETRC`），仍生效环境变量代理与 `-e` 覆盖 |
| `--rejected-log` | 无 | `FILE` | 记录递归中被拒绝 URL 及原因到 `FILE` | M7b | `tests/mirror.rs` | 已实现 (M7b)；输出与 C 版同列名的制表符分隔拒绝日志（脱敏凭据） |

### 2.3 Download（下载控制）

| 选项 | 别名 | 输入 | 旧版结果 | 目标阶段 | 自动化用例 | 差异与状态 |
| --- | --- | --- | --- | --- | --- | --- |
| `--tries` | `-t` | `NUMBER` | 设置最大重试次数（默认 20，`0` 表示无限重试） | M4 | `tests/baseline.rs`, `tests/cli.rs`, `tests/retry.rs` | 已实现 (M4)；支持 `-t`/`--tries`/`.wgetrc` `tries`/`numtries`（`0`/`inf` 为无限重试，带非零退避下限与取消支持）；进程内重试断连后自动经 `Range`/`If-Range` 续传或遇 `200` 从头重置，绝不重复字节；`-O -` 已写 stdout 后禁止重试 |
| `--retry-connrefused` | `--no-retry-connrefused` (反义) | 无 | 连接被拒绝时也按重试策略重试 | M4 | `tests/retry.rs` | 已实现 (M4)；默认连接被拒（`ConnectionRefused`）单次失败退出 `4`，启用后按 `-t` 与 `--waitretry` 重试，支持 `.wgetrc` `retry_connrefused` |
| `--retry-on-http-error` | 无 | `ERRORS` | 对逗号分隔的指定 HTTP 状态码触发重试 | M4 | `tests/retry.rs` | 已实现 (M4)；严格校验逗号分隔的 `100..=599` 状态码（非法值退出 `2`），默认仅重试 C 版 `504`；支持 `.wgetrc` `retry_on_http_error`（空值清空）；差异：HTTP 重试耗尽保留退出码 `8`（C 版落回 `TRYLIMEXC` `4`） |
| `--output-document` | `-O` | `FILE` | 将下载内容写入 `FILE`；`-O -` 仅将正文写到 stdout | M3 | `tests/download.rs`, `tests/cli.rs` | 已实现 (M3)；支持 `-qO-`/`-O-`/非 UTF-8 路径，忽略 `-P`（对齐 C 版）；**刻意安全差异**：常规文件在 `2xx` 后写同目录独占临时文件再原子提交，失败保留既有原文件（C 版在 `main.c:2001` 提前截断），缺失父目录或指向目录返回退出码 `3` |
| `--no-clobber` | `-nc` | 无 | 目标文件已存在时跳过下载不覆盖（与 `-N` 冲突退出 1） | M3 | `tests/cli.rs`, `tests/download.rs` | 已实现 (M3)；对默认文件名与 `-O FILE` 均在建连前跳过并保留原文件；**差异**：`-nc -O <已有文件>` 统一退出 `0`（C 版 `main.c:1693` 退出 `1`）；`-nc -O -` 正常写往 stdout |
| `--no-netrc` | `--netrc` (反义) | 无 | 禁止从 `.netrc` 读取认证凭据 | M7c | `tests/archive.rs` | 已实现 (M7c)；默认解析 `$HOME\.netrc` / `_netrc` 作为 HTTP/FTP 兜底凭据（`SecretString` 脱敏），`--no-netrc` 关闭 |
| `--continue` | `-c`, `--no-continue` (反义) | 无 | 依据本地已有长度发 `Range: bytes=N-` 断点续传 | M4 / M8a | `tests/resume.rs`, `tests/retry.rs`, `tests/ftp.rs` | 已实现 (M4/M7a/M8a/M8d)；支持 `.wgetrc` `continue`/`always_rest`；`.rwget.part`+`.rwget.state` 暂存，强 ETag/`Last-Modified` `If-Range` 验证，写入前拒绝冲突 `206`/FTP `SIZE`/`MDTM` 与 `REST` 超发，`-N -c` 先做 `HEAD` 防拼接，严格校验 `206`/`416`，遇 `200` 从字节 0 覆写绝不拼接；风险与细节见 1.5/1.7 节 |
| `--start-pos` | 无 | `OFFSET` | 从指定零基字节偏移开始下载 | M7c / M8b | `tests/archive.rs`, `tests/resume.rs`, `tests/ftp.rs` | 已实现 (M7c/M8b)；支持 `k`/`m`/`g` 后缀、`200 OK` O(1) 流式前缀跳过（文件/`-O -`/`--save-headers`/chunked）、严格 `206` 校验与断线绝对偏移重试（HTTP `Range` 与 FTP `REST`）、与 `-c` 同用警告禁用 `-c`；差异：初始 `416` 返回明确 `8`（见 1.9 节） |
| `--progress` | 无 | `TYPE` | 选择进度条样式（`bar`/`dot` 及参数） | M7c | `tests/archive.rs` | 已实现 (M7c，HTTP/HTTPS 摘要输出)；校验 `bar[:force\|noscroll]`/`dot[:...]`（非法退出 `2`）并输出至日志/stderr；差异：摘要模式不渲染滚动动画，`bar:force`/`bar:noscroll` 为兼容接受项，FTP/FTPS 保持标准摘要 |
| `--show-progress` | `--no-show-progress` (反义) | 无 | 在任意日志级别下强制显示进度条 | M7c | `tests/archive.rs` | 已实现 (M7c，HTTP/HTTPS)；在 `-q` 或 `-nv` 下强制输出进度至日志流 |
| `--timestamping` | `-N`, `--no-timestamping` (反义) | 无 | 仅在远端文件较新或长度变化时重新获取 | M7c / M8a | `tests/archive.rs`, `tests/ftp.rs`, `tests/mirror.rs` | 已实现 (M7c/M8a/M8d)；与 `-nc` 冲突退出 `1`；HTTP 默认 `If-Modified-Since`（`304` 保留文件退出 `0`）并支持 `--no-if-modified-since` 及 `-N -c` `HEAD` 防拼接；FTP/FTPS 支持 Unix/ISO/DOS `LIST` UTC 与 `MDTM`（含 `-m`/`-m -nd`/glob/HTTP 代理） |
| `--no-if-modified-since` | `--if-modified-since` (反义) | 无 | 时间戳模式下改用 HEAD 而非 `If-Modified-Since` | M7c | `tests/archive.rs`, `tests/ftp.rs` | 已实现 (M7c/M8d)；HTTP 与 FTP-HTTP 代理先发 `HEAD` 比对 `Last-Modified` 与 `Content-Length`，未变更时跳过 `GET` |
| `--no-use-server-timestamps` | `--use-server-timestamps` (反义) | 无 | 不按服务器 `Last-Modified` 设置本地文件时间戳 | M7c / M8a | `tests/archive.rs`, `tests/ftp.rs`, `tests/mirror.rs` | 已实现 (M7c/M8a/M8d)；HTTP（含 `416` 提交）按 `Last-Modified`、FTP/FTPS 按 `MDTM`/`LIST` 设置 `mtime`，关闭后保留本机写入时间 |
| `--server-response` | `-S`, `--no-server-response` (反义) | 无 | 打印 HTTP/FTP 服务端响应头到日志 | M7c | `tests/archive.rs` | 已实现 (M7c)；输出 HTTP 状态行与响应头（及 FTP 控制响应）至日志流 |
| `--spider` | 无 | 无 | 仅探测资源可用性，不落盘写入文件 | M3 | `tests/download.rs`, `tests/ftp.rs`, `tests/mirror.rs` | 已实现 (M3/M7a/M7b)；支持 HTTP `HEAD`/`GET` 回退、FTP `SIZE`/`LIST` 探测与零写盘递归探测 |
| `--timeout` | `-T` | `SECONDS` | 同时设置 DNS、连接、读取三类超时 | M4 | `tests/retry.rs` | 已实现 (M4)；同时设置 `dns_timeout`、`connect_timeout`、`read_timeout`，支持小数与 `s`/`m`/`h`/`d`/`w` 后缀及 `0` 禁用，非法值退出 `2`；支持 `.wgetrc` `timeout` |
| `--dns-timeout` | 无 | `SECS` | 设置 DNS 解析超时时间 | M4 | `tests/retry.rs` | 已实现 (M4)；通过可超时解析器包装强制生效（默认禁用，`0` 禁用），超时归 `NetworkError`（`4`）；支持 `.wgetrc` `dns_timeout` |
| `--connect-timeout` | 无 | `SECS` | 设置 TCP/代理连接超时时间 | M4 | `tests/retry.rs` | 已实现 (M4)；传入传输层连接超时（默认禁用，`0` 禁用），超时归 `NetworkError`（`4`）；支持 `.wgetrc` `connect_timeout` |
| `--read-timeout` | 无 | `SECS` | 设置读取无进展超时时间 | M4 | `tests/retry.rs` | 已实现 (M4)；默认 `900s`（对齐 C 版，`0` 禁用），按响应头等待与逐块无进展空闲时长判定，与 `--limit-rate` 休眠解耦不误报，超时归 `NetworkError`（`4`）；支持 `.wgetrc` `read_timeout` |
| `--wait` | `-w` | `SECONDS` | 每次请求之间等待指定秒数 | M7c | `tests/archive.rs` | 已实现 (M7c)；在连续 URL 请求间经可注入 `DownloadClock` 等待指定时长 |
| `--waitretry` | 无 | `SECONDS` | 重试间按 `1..SECONDS` 线性递增等待 | M4 | `tests/retry.rs` | 已实现 (M4)；默认 `10s`（对齐 C 版），按 `min(failed_attempt, waitretry)` 线性退避（经 `MockClock` 确定性验证）；支持 `.wgetrc` `waitretry` |
| `--random-wait` | `--no-random-wait` (反义) | 无 | 在 `0.5*WAIT..1.5*WAIT` 范围内随机等待 | M7c | `tests/archive.rs` | 已实现 (M7c)；使用 `ring::rand::SystemRandom` 在 `[0.5*wait, 1.5*wait]` 随机缩放间隔 |
| `--no-proxy` | `--proxy` / `-Y` (反义) | 无 | 显式关闭代理，强制直连 | M2 | `tests/cli.rs`, `tests/config.rs` | 已实现 (M2)；支持 `--proxy`、`--proxy=on|off`、`--no-proxy` 与 `-Y on|off`，强制每跳路由返回直连 |
| `--quota` | `-Q` | `NUMBER` | 限制递归下载总字节配额 | M7c | `tests/archive.rs` | 已实现 (M7c)；累计下载字节超过配额后停止拉取后续 URL（不截断当前单文件，`0`/`inf` 为无限） |
| `--bind-address` | 无 | `ADDRESS` | 绑定本地源 IP/主机地址发起连接 | M7c | `tests/archive.rs` | 已实现 (M7c)；解析本地 IP 并绑定 HTTP（`local_address`）与 FTP（`TcpSocket::bind`）出站地址 |
| `--limit-rate` | 无 | `RATE` | 限制下载速率（支持 `k`/`m` 后缀） | M4 | `tests/retry.rs` | 已实现 (M4)；支持小数与 `k`/`m`/`g`/`t` 二进制后缀、`0`/`inf` 禁用，非法值退出 `2`；基于 `DownloadClock` 精确限速且独立于 `--read-timeout` 之外，支持 `.wgetrc` `limit_rate` |
| `--no-dns-cache` | `--dns-cache` (反义) | 无 | 禁用内部 DNS 缓存 | M7c | `tests/archive.rs` | 已实现 (M7c)；控制 `RwgetDnsResolver` 内部缓存开关 |
| `--restrict-file-names` | 无 | `OS` | 按操作系统/编码规则限制落盘文件名字符 | M7c | `tests/archive.rs` | 已实现 (M7c，平台安全边界)；校验 `unix`/`windows`/`nocontrol`/`ascii`/`lowercase`/`uppercase`（非法退出 `2`），`ascii`/`lowercase`/`uppercase` 生效；Windows 平台恒强制非法字符/控制字符/穿越/保留设备名防护，`unix`/`windows`/`nocontrol` 不放宽安全约束（见 1.9 节） |
| `--ignore-case` | `--no-ignore-case` (反义) | 无 | 文件/目录匹配时忽略大小写 | M7b / M8d | `tests/mirror.rs`, `tests/ftp.rs` | 已实现 (M7b/M8d)；作用于 `-A`/`-R`/`-I`/`-X`/`-np`/正则过滤及 FTP glob 匹配 |
| `--inet4-only` | `-4` | 无 | 仅连接 IPv4 地址（与 `-6` 冲突退出 1） | M7c | `tests/archive.rs` | 已实现 (M7c)；HTTP 与 FTP 解析器仅保留 IPv4，与 `-6` 冲突退出 `1` |
| `--inet6-only` | `-6` | 无 | 仅连接 IPv6 地址（与 `-4` 冲突退出 1） | M7c | `tests/archive.rs` | 已实现 (M7c)；HTTP 与 FTP 解析器仅保留 IPv6，与 `-4` 冲突退出 `1` |
| `--prefer-family` | 无 | `FAMILY` | 优先尝试指定地址族（`IPv6`/`IPv4`/`none`） | M7c | `tests/archive.rs` | 已实现 (M7c)；稳定排序优先尝试指定地址族，非法值退出 `2` |
| `--user` | 无 | `USER` | 同时设置 HTTP 和 FTP 认证用户名 | M5 | `tests/web.rs`, `tests/ftp.rs` | 已实现 (M5/M7a)；用于 HTTP/HTTPS 与 FTP 源站认证（低于协议专用选项），与代理凭据严格隔离 |
| `--password` | 无 | `PASS` | 同时设置 HTTP 和 FTP 认证密码 | M5 | `tests/web.rs`, `tests/ftp.rs` | 已实现 (M5/M7a)；`SecretString` 封装，`Debug`/日志全程脱敏 `<redacted>` |
| `--ask-password` | `--no-ask-password` (反义) | 无 | 交互式提示输入密码（与 `--password` 冲突退出 1） | M7c | `tests/archive.rs` | 已实现 (M7c)；从 stdin 安全读取密码为 `SecretString`，与显式密码/`--use-askpass` 冲突退出 `1` |
| `--use-askpass` | 无 | `COMMAND` | 调用外部凭据程序（或 `WGET_ASKPASS`/`SSH_ASKPASS`）获取账密 | M7c | `tests/archive.rs` | 已实现 (M7c)；调用外部命令或 `WGET_ASKPASS`/`SSH_ASKPASS` 获取 `SecretString`，三者皆缺退出 `2` |
| `--no-iri` | `--iri` (反义) | 无 | 关闭 IRI/IDN 国际化支持 | M5 | `tests/web.rs` | 已实现 (M5)；默认开启 UTS #46 IDNA Punycode 与 UTF-8 路径编码，`--no-iri` 显式拒绝非 ASCII 域名返回 `2` |
| `--local-encoding` | 无 | `ENC` | 指定本地 IRI 字符编码 | M5 / M8d | `tests/web.rs`, `tests/batch.rs` | 仅校验与 UTF-8 透传 (M5/M8d)；校验编码名合法性并原生支持 UTF-8，传入非 UTF-8 编码时非静默告警且不执行 `iconv` 转码（见 1.6 节） |
| `--remote-encoding` | 无 | `ENC` | 指定远端默认 IRI 字符编码 | M5 / M8d | `tests/web.rs`, `tests/batch.rs` | 仅校验与 UTF-8 透传 (M5/M8d)；校验编码名合法性并原生支持 UTF-8，传入非 UTF-8 编码时非静默告警且不执行 `iconv` 转码（见 1.6 节） |
| `--unlink` | `--no-unlink` (反义) | 无 | 覆写前先删除已有目标文件 | M7c / M8d | `tests/archive.rs`, `tests/resume.rs`, `tests/ftp.rs` | 已实现 (M7c/M8d)；原子提交替换前（含 HTTP `416`/FTP sidecar/目录索引/glob `-O` 提交）先移除已有目标文件 |

### 2.4 Directories（目录结构）

| 选项 | 别名 | 输入 | 旧版结果 | 目标阶段 | 自动化用例 | 差异与状态 |
| --- | --- | --- | --- | --- | --- | --- |
| `--no-directories` | `-nd` | 无 | 递归时不创建目录层次，直接保存到当前目录 | M7b | `tests/mirror.rs` | 已实现 (M7b)；扁平落盘至 `cwd` 或 `-P`，显式覆盖 `-r`/`-m`/`-p` 的默认目录树 |
| `--force-directories` | `-x`, `--directories` | 无 | 强制按 URL 路径创建目录层次 | M7b | `tests/mirror.rs` | 已实现 (M7b)；非递归与递归模式均强制按层次目录落盘并严格校验目录安全 |
| `--no-host-directories` | `-nH`, `--host-directories` (反义) | 无 | 不创建主机名顶层目录 | M7b | `tests/mirror.rs` | 已实现 (M7b)；省略主机名顶层目录，支持 `.wgetrc` `add_hostdir` |
| `--protocol-directories` | `--no-protocol-directories` (反义) | 无 | 在目录层次中加入协议名目录（如 `http/`） | M7b | `tests/mirror.rs` | 已实现 (M7b)；在目录树顶层前置 `http/`、`https/`、`ftp/`、`ftps/` |
| `--directory-prefix` | `-P` | `PREFIX` | 将所有落盘文件保存到 `PREFIX/` 目录树下 | M3 | `tests/download.rs`, `tests/cli.rs`, `tests/mirror.rs` | 已实现 (M3/M7b)；支持 `-Pdir`/`-P dir`/`.wgetrc` `dir_prefix` 与非 UTF-8 路径，自动创建缺失目录，严格拦截路径穿越与 Windows 保留设备名，`-O FILE` 时按 C 版规则忽略 `-P` |
| `--cut-dirs` | 无 | `NUMBER` | 忽略远端 URL 路径前 `NUMBER` 层目录 | M7b | `tests/mirror.rs` | 已实现 (M7b)；跳过前 `N` 层远端路径目录段，支持 `.wgetrc` `cut_dirs` |

### 2.5 HTTP options（HTTP 选项）

| 选项 | 别名 | 输入 | 旧版结果 | 目标阶段 | 自动化用例 | 差异与状态 |
| --- | --- | --- | --- | --- | --- | --- |
| `--http-user` | 无 | `USER` | 设置 HTTP 源站认证用户名 | M5 | `tests/web.rs` | 已实现 (M5)；优先于 `--user` 与 URL 内嵌凭据，支持 Basic 与 Digest（MD5/MD5-sess/SHA-256/SHA-256-sess），与代理凭据严格隔离 |
| `--http-password` | `--http-passwd` (弃用) | `PASS` | 设置 HTTP 源站认证密码 | M5 | `tests/web.rs` | 已实现 (M5)；优先于 `--password` 与 URL 内嵌凭据，全程脱敏不入日志，错误凭据退出 `6` |
| `--no-cache` | `--cache` (反义) | 无 | 发送 `Cache-Control: no-cache` 与 `Pragma: no-cache` | M7c | `tests/archive.rs` | 已实现 (M7c)；附带 `Cache-Control: no-cache` 与 `Pragma: no-cache` 请求头 |
| `--default-page` | 无 | `NAME` | 目录型 URL 的默认文件名（默认为 `index.html`） | M7c | `tests/archive.rs` | 已实现 (M7c)；覆盖目录型 URL 默认文件名并经 Windows 安全净化 |
| `--adjust-extension` | `-E`, `--html-extension` (弃用), `--no-adjust-extension` (反义) | 无 | 为 HTML/CSS 响应自动补齐 `.html`/`.css` 后缀 | M7b | `tests/mirror.rs` | 已实现 (M7b)；依响应 `Content-Type` 自动补齐 `.html`/`.css` 并与 `-k` 改写保持一致 |
| `--ignore-length` | `--no-ignore-length` (反义) | 无 | 忽略服务端 `Content-Length` 响应头 | M7c | `tests/archive.rs` | 已实现 (M7c)；提前 EOF 视为正常流结束并保存已收字节（见 1.9 节 Hyper 上界说明） |
| `--header` | 无 | `STRING` | 向 HTTP 请求追加或覆盖自定义请求头 | M3 | `tests/download.rs`, `tests/cli.rs` | 已实现 (M3)；支持可重复 `--header` 与 `.wgetrc` `header`（`Name: val` 覆盖/设置、`Name:` 删除/抑制默认头、空串 `""` 清空已累积自定义头）；`Authorization`/`Proxy-Authorization`/`Cookie` 在 `Debug`/`Display` 脱敏且跨源重定向自动剥离 |
| `--compression` | 无 | `TYPE` | 设置内容压缩（`auto`/`gzip`/`none`，默认 `none`） | M5 | `tests/download.rs`, `tests/web.rs` | 已实现 (M5)；默认 `none` 原样保存原始字节；`gzip` 发 `Accept-Encoding: gzip` 并流式解压；`auto` 发 `gzip, deflate` 并流式解压 gzip/zlib/raw-deflate（纯 Rust `miniz_oxide`，零 C zlib）；损坏流退出 `7` 且不提交文件 |
| `--max-redirect` | 无 | `NUMBER` | 单次请求允许的最大重定向跳数（默认 20） | M3 | `tests/download.rs`, `tests/cli.rs` | 已实现 (M3)；支持 `301`/`302`/`303`/`307`/`308`（含相对/绝对 `Location`），超限退出 `8`（对齐 C 版 `WRONGCODE`），非 http/https 跳转退出 `7`，每跳重算代理路由，跨源剥离凭据，负数/非法值退出 `2` |
| `--proxy-user` | 无 | `USER` | 设置代理认证用户名（优先于代理 URL 内凭据规则按基线锁定） | M2 | `tests/cli.rs`, `tests/config.rs` | 已实现 (M2)；与 C 版一致：仅当 `proxy_user` 与 `proxy_password` 均已显式配置时覆盖代理 URL 内嵌凭据 |
| `--proxy-password` | `--proxy-passwd` (弃用) | `PASS` | 设置代理认证密码 | M2 | `tests/cli.rs`, `tests/config.rs` | 已实现 (M2)；`Debug`/`Display` 与错误输出全程脱敏为 `<redacted>`，严禁明文泄露 |
| `--referer` | 无 | `URL` | 请求携带 `Referer: URL` 头 | M3 | `tests/download.rs`, `tests/cli.rs` | 已实现 (M3)；支持 `--referer` 与 `.wgetrc` `referer`，URL 凭据在 `Debug` 中脱敏 |
| `--save-headers` | `--no-save-headers` (反义) | 无 | 将 HTTP 响应头一并写入输出文件开头 | M7c | `tests/archive.rs` | 已实现 (M7c)；将 `HTTP/1.1 <status>` 与响应头及空行前置写入输出文件或 stdout |
| `--user-agent` | `-U` | `AGENT` | 自定义 `User-Agent` 头（空字符串时不发送） | M3 | `tests/download.rs`, `tests/cli.rs` | 已实现 (M3)；默认发送 `rwget/<version>`，`-U ""` 或 `user_agent =` 省略 `User-Agent` 头 |
| `--no-http-keep-alive` | `--http-keep-alive` (反义) | 无 | 禁用 HTTP 持久连接 | M7c | `tests/archive.rs` | 已实现 (M7c)；发送 `Connection: close` 并设置 `pool_max_idle_per_host(0)` |
| `--no-cookies` | `--cookies` (反义) | 无 | 禁用 Cookie 解析、存储与发送 | M5 | `tests/web.rs` | 已实现 (M5)；禁用加载、发送、存储与保存（不创建 `--save-cookies` 文件） |
| `--load-cookies` | 无 | `FILE` | 会话前从 Netscape 格式文件加载 Cookie | M5 | `tests/web.rs` | 已实现 (M5)；支持 `#HttpOnly_`、跳过过期与 PSL 公共后缀污染条目，文件不存在时非静默提示并继续（对齐 C 版） |
| `--save-cookies` | 无 | `FILE` | 会话后将 Cookie 以 Netscape 格式保存到文件 | M5 | `tests/web.rs`, `tests/batch.rs` | 已实现 (M5)；同目录临时文件原子提交，批处理含部分失败时仍正常落盘，自动过滤过期与未启用保留的会话 Cookie |
| `--keep-session-cookies` | 无 | 无 | 加载并保存会话期（无过期时间）Cookie | M5 | `tests/web.rs`, `tests/batch.rs` | 已实现 (M5)；支持 `.wgetrc` `keep_session_cookies`，保存会话期 Cookie（`expiry=0`）并在再次加载时还原 |
| `--post-data` | 无 | `STRING` | 以 POST 方法发送字符串表单数据（与 `--post-file`/`--method` 冲突退出 1） | M5 | `tests/web.rs` | 已实现 (M5)；默认 `Content-Type: application/x-www-form-urlencoded`（可被 `--header` 覆盖），301/302/303 转 GET 并丢弃正文，307/308 与 401 认证重试保留 POST 与正文；与 `--post-file` 同时使用退出 `1` |
| `--post-file` | 无 | `FILE` | 以 POST 方法发送文件内容 | M5 | `tests/web.rs` | 已实现 (M5)；按原始字节发送文件正文，文件缺失/不可读退出 `3`（对齐 `Test--post-file.px`），与 `--post-data` 互斥退出 `1` |
| `--method` | 无 | `HTTPMethod` | 指定自定义 HTTP 请求方法（如 `HEAD`/`PUT`/`DELETE`） | M7c / M8b | `tests/archive.rs` | 已实现 (M7c/M8b)；支持自定义 RFC 9110 方法（非法退出 `2`，与 `--post-*` 冲突退出 `1`）；`--method=HEAD` 按 RFC 9110 无正文语义处理、零重试、不创建文件、允许配合 `--warc-file` 并通过 C 版对照 |
| `--body-data` | 无 | `STRING` | 配合 `--method` 发送字符串请求体 | M7c | `tests/archive.rs` | 已实现 (M7c)；配合 `--method` 发送字符串正文并在 `Debug` 中脱敏，与 `--body-file`/`--post-*` 冲突退出 `1` |
| `--body-file` | 无 | `FILE` | 配合 `--method` 发送文件请求体 | M7c | `tests/archive.rs` | 已实现 (M7c)；配合 `--method` 发送文件字节，缺失文件退出 `3` |
| `--content-disposition` | `--no-content-disposition` (反义) | 无 | 尊重 `Content-Disposition` 响应头决定文件名 | M7c | `tests/archive.rs` | 已实现 (M7c)；优先解析 RFC 5987 `filename*=`，剥离服务端路径前缀并强制 Windows 安全命名与目录边界校验 |
| `--content-on-error` | `--no-content-on-error` (反义) | 无 | 在 4xx/5xx 服务端错误时仍输出响应正文 | M7c | `tests/archive.rs` | 已实现 (M7c)；4xx/5xx 仍原子落盘/输出正文并保留错误退出码（`8`/`6`） |
| `--auth-no-challenge` | 无 | 无 | 不等待 `401` 质询即预先发送 HTTP Basic 认证头 | M5 | `tests/web.rs` | 已实现 (M5)；初始请求预先发送源站 Basic 认证头，跨源重定向严格剥离且不转发给第二源站 |

### 2.6 HTTPS (SSL/TLS) options（HTTPS / TLS 选项）

| 选项 | 别名 | 输入 | 旧版结果 | 目标阶段 | 自动化用例 | 差异与状态 |
| --- | --- | --- | --- | --- | --- | --- |
| `--secure-protocol` | 无 | `PR` | 指定 TLS/SSL 协议版本（`auto`/`TLSv1`/`TLSv1_1`/`TLSv1_2`/`PFS` 等） | M7c | `tests/archive.rs` | 已实现 (M7c)；支持 `auto`/`PFS`/`TLSv1_2`/`TLSv1_3`；差异：现代 Rustls 显式拒绝已废弃 `SSLv2`/`SSLv3`/`TLSv1`/`TLSv1_1`（退出 `5`，见 1.9 节） |
| `--https-only` | `--no-https-only` (反义) | 无 | 递归时仅跟踪 HTTPS 链接 | M7b | `tests/mirror.rs` | 已实现 (M7b)；递归阶段拒绝非 `https://` 子链接并记录 `NOTHTTPS` |
| `--no-check-certificate` | `--check-certificate` (反义) | 无 | 跳过服务端证书与主机名验证 | M5 | `tests/web.rs`, `tests/ftp.rs` | 已实现 (M5/M7a)；默认强制校验证书，仅显式传入时绕过校验（同时按 RFC 6797 不记录未校验连接的 HSTS）；常规测试禁止以跳过校验作为通过条件 |
| `--certificate` | 无 | `FILE` | 指定 mTLS 客户端证书文件 | M7c | `tests/archive.rs` | 已实现 (M7c)；支持 PEM/DER 及含私钥的合并 PEM，统一生效于 HTTPS 与 FTPS |
| `--certificate-type` | 无 | `TYPE` | 客户端证书编码类型（`PEM`/`DER`） | M7c | `tests/archive.rs` | 已实现 (M7c)；支持 `PEM`（默认）与 `DER`，非法值退出 `2` |
| `--private-key` | 无 | `FILE` | 指定 mTLS 客户端私钥文件 | M7c | `tests/archive.rs` | 已实现 (M7c)；支持 PEM/DER，缺失退出 `3`，无效密钥退出 `5` |
| `--private-key-type` | 无 | `TYPE` | 客户端私钥编码类型（`PEM`/`DER`） | M7c | `tests/archive.rs` | 已实现 (M7c)；支持 `PEM`（默认）与 `DER`，非法值退出 `2` |
| `--ca-certificate` | 无 | `FILE` | 指定自定义 CA 证书包文件用于校验证书 | M5 | `tests/transport.rs`, `tests/web.rs`, `tests/ftp.rs` | 已实现 (M5/M7a)；从 PEM 文件加载自定义 CA 根证书并经编译后 `wget.exe` 端到端验证；缺失文件退出 `3`，非法/空 PEM 退出 `5` |
| `--ca-directory` | 无 | `DIR` | 指定 OpenSSL 哈希格式 CA 目录 | M7c | `tests/archive.rs` | 已实现 (M7c)；加载目录内 `.pem`/`.crt`/`.cer`/`.0..9` 根证书，目录缺失退出 `3` |
| `--crl-file` | 无 | `FILE` | 指定证书吊销列表（CRL）文件 | M7c | `tests/archive.rs` | 已实现 (M7c)；加载 PEM/DER CRL 交由 `WebPkiServerVerifier` 校验，已吊销证书退出 `5` |
| `--pinnedpubkey` | 无 | `FILE/HASHES` | 校验对端公钥文件或 `sha256//` 指纹列表 | M7c | `tests/archive.rs` | 已实现 (M7c)；支持 `sha256//<base64>` 列表与 PEM/DER 证书/公钥文件，经 `x509-parser` 校验叶证书 SPKI SHA-256（不匹配退出 `5`） |
| `--random-file` | 无 | `FILE` | 为旧版 OpenSSL PRNG 提供随机种子文件 | M7c | `tests/archive.rs` | 已实现 (M7c，设计差异)；校验文件可读性（缺失退出 `3`），底层始终采用现代系统 CSPRNG（`ring::rand::SystemRandom`，见 1.9 节） |
| `--ciphers` | 无 | `STR` | 直接传递底层 SSL/TLS 密码套件字符串 | M7c | `tests/archive.rs` | 已实现 (M7c，设计差异)；过滤 Rustls 套件并兼容常见 OpenSSL TLS 1.2/1.3 别名，零匹配时退出 `5`（见 1.9 节） |

### 2.7 HSTS options（HSTS 选项）

| 选项 | 别名 | 输入 | 旧版结果 | 目标阶段 | 自动化用例 | 差异与状态 |
| --- | --- | --- | --- | --- | --- | --- |
| `--no-hsts` | `--hsts` (反义) | 无 | 禁用 HSTS 升级与读写缓存文件 | M5 | `tests/cli.rs`, `tests/web.rs` | 已实现 (M5)；默认启用 HSTS（仅在有效 HTTPS 非 IP 响应记录，脏标志写盘，支持 `includeSubDomains`/`max-age=0`/伪时钟过期），`--no-hsts` 完全关闭 |
| `--hsts-file` | 无 | `FILE` | 指定独立 HSTS 数据库文件路径（覆盖默认 `$HOME/.wget-hsts`） | M5 | `tests/web.rs` | 已实现 (M5)；支持 `.wgetrc` `hsts_file`，同目录临时文件原子写入，未变更时绝不创建/改写文件 |

### 2.8 FTP options（FTP 选项）

| 选项 | 别名 | 输入 | 旧版结果 | 目标阶段 | 自动化用例 | 差异与状态 |
| --- | --- | --- | --- | --- | --- | --- |
| `--ftp-user` | 无 | `USER` | 设置 FTP 登录用户名 | M7a | `tests/ftp.rs` | 已实现 (M7a)；支持 `.wgetrc` `ftp_user`/`login`，优先级 `--ftp-user` > `--user` > URL 内嵌 > `anonymous` |
| `--ftp-password` | `--ftp-passwd` (弃用) | `PASS` | 设置 FTP 登录密码 | M7a | `tests/ftp.rs` | 已实现 (M7a)；支持 `.wgetrc` `ftp_password`/`ftp_passwd`，`SecretString` 全程脱敏，错误凭据退出 `6` 且零重试 |
| `--no-remove-listing` | `--dont-remove-listing`, `--remove-listing` (反义) | 无 | 保留 FTP 目录列表临时文件 `.listing` | M7a | `tests/ftp.rs` | 已实现 (M7a)；默认下载目录索引后不残留 `.listing`，开启后通过原子暂存保留 `.listing` |
| `--no-glob` | `--glob` (反义) | 无 | 关闭 FTP 通配符展开 | M7a | `tests/ftp.rs` | 已实现 (M7a)；默认对含未转义 `*`/`?`/`[` 的文件名展开并过滤不安全路径，`--no-glob` 按字面发送 `RETR` |
| `--no-passive-ftp` | `--passive-ftp` (反义) | 无 | 关闭被动模式（PASV），改用主动模式（PORT） | M7a | `tests/ftp.rs` | 已实现 (M7a)；默认 `PASV`/`EPSV` 且绝不静默回退至 `PORT`，`--no-passive-ftp` 显式使用 `PORT`/`EPRT` |
| `--preserve-permissions` | `--no-preserve-permissions` (反义) | 无 | 保留远端 FTP 文件权限位 | M7a | `tests/ftp.rs` | 已实现 (M7a)；Windows 差异：NTFS 无 1:1 POSIX 权限位，按属主写位（`0o200`）映射只读属性（见 1.7 节） |
| `--retr-symlinks` | `--no-retr-symlinks` (反义) | 无 | 递归/通配 FTP 时下载符号链接指向的文件 | M7a | `tests/ftp.rs` | 已实现 (M7a)；默认 `on` 拉取目标文件内容，Windows 差异：`--no-retr-symlinks` 安全跳过符号链接而非创建本地链接 |

### 2.9 FTPS options（FTPS 选项）

| 选项 | 别名 | 输入 | 旧版结果 | 目标阶段 | 自动化用例 | 差异与状态 |
| --- | --- | --- | --- | --- | --- | --- |
| `--ftps-implicit` | `--no-ftps-implicit` (反义) | 无 | 使用隐式 FTPS（默认端口 990） | M7a | `tests/ftp.rs` | 已实现 (M7a)；建连即执行 TLS 握手与严格证书/主机名校验，默认端口 `990` 且不发 `AUTH TLS` |
| `--ftps-resume-ssl` | `--no-ftps-resume-ssl` (反义) | 无 | 数据连接复用控制连接的 TLS 会话 | M7a | `tests/ftp.rs` | 已实现 (M7a)；默认 `on` 共享 `Arc<rustls::ClientConfig>` 会话缓存并在数据通道复验 `HandshakeKind::Resumed` |
| `--ftps-clear-data-connection` | `--no-ftps-clear-data-connection` (反义) | 无 | 仅加密控制通道，数据通道明文传输 | M7a | `tests/ftp.rs` | 已实现 (M7a)；默认发送 `PBSZ 0` + `PROT P` 加密数据通道，开启后发送 `PROT C` 明文数据通道 |
| `--ftps-fallback-to-ftp` | `--no-ftps-fallback-to-ftp` (反义) | 无 | 服务端不支持 FTPS 时回退至明文 FTP | M7a | `tests/ftp.rs` | 已实现 (M7a)；默认关闭且遭拒退出 `7`（见 1.7 节），开启后打印提示并回退明文 FTP |

### 2.10 WARC options（WARC 归档选项）

| 选项 | 别名 | 输入 | 旧版结果 | 目标阶段 | 自动化用例 | 差异与状态 |
| --- | --- | --- | --- | --- | --- | --- |
| `--warc-file` | 无 | `FILENAME` | 将请求与响应归档写入 `.warc.gz`（或 `.warc`）文件 | M7c / M8c | `tests/archive.rs` | 已实现 (M7c/M8c/M8d)；支持独立多段 GZIP `.warc.gz` 与明文 `.warc`，无界流式归档大型重定向/非成功/chunked 响应、`WARC-Truncated`、非孤立延迟请求与同卷配对、FTP 与 FTP-HTTP 代理归档、严格二进制 `Content-Length` 及全路径凭据脱敏（含 `-qe` 组合短参数） |
| `--warc-header` | 无 | `STRING` | 向 `warcinfo` 记录插入自定义头字段 | M7c | `tests/archive.rs` | 已实现 (M7c/M8d)；校验 `Name: Value` 格式，空串清空已累积头，敏感认证头在调试与参数归档中脱敏 |
| `--warc-max-size` | 无 | `NUMBER` | 限制单个 WARC 分卷最大字节数 | M7c | `tests/archive.rs` | 已实现 (M7c/M8d)；按 `-00000`、`-00001` 轮转分卷（请求与响应配对恒落同卷）并将元数据写入 `-meta.warc[.gz]` |
| `--warc-cdx` | `--no-warc-cdx` (反义) | 无 | 生成对应的 CDX 索引文件 | M7c / M8c | `tests/archive.rs` | 已实现 (M7c/M8c/M8d)；截断写出 `<base>.cdx`（11 列标准表头），对 `a`/`m`/`r`/`g` 转义空白并脱敏重定向凭据，截断/无正文/`206` 记录在 `k` 列输出 `-` |
| `--warc-dedup` | 无 | `FILENAME` | 依据指定 CDX 文件去重记录 | M7c / M8c | `tests/archive.rs` | 已实现 (M7c/M8c/M8d)；命中完整有效记录的 `(URL, SHA-1)` 时写出 `WARC-Type: revisit` 并指向 `WARC-Refers-To`，自动跳过截断/无正文/`206` 条目杜绝误去重 |
| `--no-warc-compression` | `--warc-compression` (反义) | 无 | 不使用 GZIP 压缩 WARC 输出 | M7c | `tests/archive.rs` | 已实现 (M7c)；默认纯 Rust `flate2` 多段 GZIP，关闭后输出明文 `.warc` |
| `--no-warc-digests` | `--warc-digests` (反义) | 无 | 不计算 SHA-1 摘要 | M7c | `tests/archive.rs` | 已实现 (M7c)；默认通过 `ring` 计算 RFC 4648 Base32 SHA-1 块/载荷摘要，关闭后省略摘要头 |
| `--no-warc-keep-log` | `--warc-keep-log` (反义) | 无 | 不把运行日志保存为 WARC 记录 | M7c | `tests/archive.rs` | 已实现 (M7c)；默认归档 `wget.log` 资源记录，关闭后省略 |
| `--warc-tempdir` | 无 | `DIRECTORY` | 指定 WARC 写入器临时文件目录 | M7c | `tests/archive.rs` | 已实现 (M7c)；前置校验目录存在（否则退出 `3`），所有临时文件 RAII 自动清理 |

### 2.11 Recursive download（递归下载与离线改写）

| 选项 | 别名 | 输入 | 旧版结果 | 目标阶段 | 自动化用例 | 差异与状态 |
| --- | --- | --- | --- | --- | --- | --- |
| `--recursive` | `-r` | 无 | 开启递归下载 | M7b | `tests/mirror.rs` | 已实现 (M7b)；BFS 遍历与规范化去重防环路，默认开启目录层次（可被 `-nd` 覆盖），支持 HTTP/HTTPS 与递归 FTP |
| `--level` | `-l` | `NUMBER` | 最大递归深度（默认 5，`inf` 或 `0` 表示无限） | M7b | `tests/mirror.rs` | 已实现 (M7b)；支持数字与 `0`/`inf`（无限深度）及 `.wgetrc` `reclevel` |
| `--delete-after` | `--no-delete-after` (反义) | 无 | 下载完成后删除本地文件 | M7b / M8a | `tests/mirror.rs`, `tests/archive.rs`, `tests/batch.rs`, `tests/ftp.rs` | 已实现 (M7b/M8a/M8d)；仅删除本次实际新建/替换的下载文件并清理新建空目录（`-O` 绝不删用户既有目录，`robots.txt` 改内存抓取）；绝不删除跳过下载的既有文件（`304`/HEAD/`-nc`/FTP `-N`/`-c` 已完整），较 C 版 `-nc --delete-after` 更安全（见 1.8 节） |
| `--convert-links` | `-k`, `--no-convert-links` (反义) | 无 | 将已下载 HTML/CSS 中的链接改写为本地相对路径 | M7b | `tests/mirror.rs` | 已实现 (M7b)；已下载目标改写为相对路径并保留 `#fragment`，未下载相对链接转为绝对 URL，置空 `<base href>`，原子提交 |
| `--convert-file-only` | `--no-convert-file-only` (反义) | 无 | 仅改写 URL 的文件名部分（basename） | M7b | `tests/mirror.rs` | 已实现 (M7b)；保留协议/主机/目录前缀仅替换文件名并保留 `#fragment` |
| `--backups` | 无 | `N` | 覆盖文件 `X` 前最多轮转保留 `N` 份备份 | M7c / M8d | `tests/archive.rs`, `tests/resume.rs`, `tests/ftp.rs` | 已实现 (M7c/M8d)；覆盖前（含 HTTP `416`/FTP sidecar/目录索引/glob `-O` 及 `robots.txt`）按 `X.N-1 -> X.N`、...、`X -> X.1` 轮转保留备份 |
| `--backup-converted` | `-K`, `--no-backup-converted` (反义) | 无 | 改写链接前将原文件备份为 `X.orig` | M7b | `tests/mirror.rs` | 已实现 (M7b)；仅在文件实际改写前原子写出 `.orig` 备份 |
| `--mirror` | `-m` | 无 | 快捷组合，等价于 `-N -r -l inf --no-remove-listing` | M7b / M7c | `tests/mirror.rs`, `tests/archive.rs` | 已实现 (M7b/M7c)；等价开启 `-N -r -l inf --no-remove-listing` |
| `--page-requisites` | `-p`, `--no-page-requisites` (反义) | 无 | 下载完整显示页面所需的图片、样式表等全部资源 | M7b | `tests/mirror.rs` | 已实现 (M7b)；在叶深度仍拉取内联图片/CSS/脚本/CSS `url()`，并对内联资源豁免 `-np` |
| `--strict-comments` | `--no-strict-comments` (反义) | 无 | 按严格 SGML 规则解析 HTML 注释 | M7b | `tests/mirror.rs` | 已实现 (M7b)；控制 HTML 注释按 SGML `--` 翻转或标准 `<!-- ... -->` 解析 |

### 2.12 Recursive accept/reject（递归过滤规则）

| 选项 | 别名 | 输入 | 旧版结果 | 目标阶段 | 自动化用例 | 差异与状态 |
| --- | --- | --- | --- | --- | --- | --- |
| `--accept` | `-A` | `LIST` | 逗号分隔的允许扩展名/通配模式列表 | M7b / M8a | `tests/mirror.rs` | 已实现 (M7b/M8a)；支持后缀与通配模式，新抓取的中间 HTML 采链后按规则清理，跳过下载的既有 HTML 保留不误删 |
| `--reject` | `-R` | `LIST` | 逗号分隔的拒绝扩展名/通配模式列表 | M7b / M8a | `tests/mirror.rs` | 已实现 (M7b/M8a)；支持后缀与通配模式及 `--ignore-case`，保留跳过下载的既有文件 |
| `--accept-regex` | 无 | `REGEX` | 匹配允许下载 URL 的正则表达式 | M7b | `tests/mirror.rs` | 已实现 (M7b)；纯 Rust `regex` 线性匹配，提前校验语法（非法返回退出码 `2`） |
| `--reject-regex` | 无 | `REGEX` | 匹配拒绝下载 URL 的正则表达式 | M7b | `tests/mirror.rs` | 已实现 (M7b)；纯 Rust `regex` 线性匹配，拒绝后记录 `REGEX` |
| `--regex-type` | 无 | `TYPE` | 正则引擎类型（基线默认 `posix`） | M7b | `tests/mirror.rs` | 兼容校验项 (M7b)；接受 `posix`/`pcre`（非法退出 `2`），但两者在运行时均由同一纯 Rust 线性 `regex` 引擎执行（不支持 PCRE 回溯/环视，见 1.8 节） |
| `--domains` | `-D` | `LIST` | 逗号分隔的允许域名列表 | M7b | `tests/mirror.rs` | 已实现 (M7b)；按域名后缀匹配（大小写不敏感） |
| `--exclude-domains` | 无 | `LIST` | 逗号分隔的排除域名列表 | M7b | `tests/mirror.rs` | 已实现 (M7b)；排除指定域名及其子域 |
| `--follow-ftp` | `--no-follow-ftp` (反义) | 无 | 递归时跟踪 HTML 文档中的 FTP 链接 | M7b | `tests/mirror.rs` | 已实现 (M7b)；默认跳过 HTML 中的 `ftp://`/`ftps://` 链接，启用后允许跟踪下载 |
| `--follow-tags` | 无 | `LIST` | 仅跟踪指定 HTML 标签中的链接 | M7b | `tests/mirror.rs` | 已实现 (M7b)；仅收集指定 HTML 标签内链接 |
| `--ignore-tags` | 无 | `LIST` | 忽略指定 HTML 标签中的链接 | M7b | `tests/mirror.rs` | 已实现 (M7b)；忽略指定 HTML 标签内链接 |
| `--span-hosts` | `-H`, `--no-span-hosts` (反义) | 无 | 递归时允许跨越到外部主机 | M7b | `tests/mirror.rs` | 已实现 (M7b)；默认限制同主机，开启后允许跨主机并配合 `-D`/`--exclude-domains` 过滤 |
| `--relative` | `-L`, `--no-relative` (反义) | 无 | 仅跟踪相对链接 | M7b | `tests/mirror.rs` | 已实现 (M7b)；严格对齐 C 版 `html-url.c:358`（`!has_scheme && !starts_with('/')`） |
| `--include-directories` | `-I` | `LIST` | 允许递归进入的目录前缀列表 | M7b | `tests/mirror.rs` | 已实现 (M7b)；支持目录前缀与通配符及 `--ignore-case` |
| `--trust-server-names` | `--no-trust-server-names` (反义) | 无 | 使用重定向后最终 URL 的路径末段作为本地文件名 | M7c | `tests/archive.rs` | 已实现 (M7c)；启用后按重定向最终 URL 路径末段经 Windows 安全净化命名 |
| `--exclude-directories` | `-X` | `LIST` | 排除递归进入的目录前缀列表 | M7b | `tests/mirror.rs` | 已实现 (M7b)；支持目录前缀与通配符及 `--ignore-case` |
| `--no-parent` | `-np`, `--parent` (反义) | 无 | 递归时不向上回溯至父目录 | M7b | `tests/mirror.rs` | 已实现 (M7b)；禁止上溯起始 URL 父目录，对 `-p` 内联资源按 C 版规则豁免 |

### 2.13 维护分支代理补丁、配置查找与 Windows 交付行为（`PATCHES.md` & `README.md`）

| 选项 | 别名 | 输入 | 旧版结果 | 目标阶段 | 自动化用例 | 差异与状态 |
| --- | --- | --- | --- | --- | --- | --- |
| `use_proxy`（配置/`-e`） | `--proxy`, `--no-proxy` | `on` / `off` | 控制是否启用代理路由（默认 `on`） | M2 | `tests/cli.rs`, `tests/config.rs` | 已实现 (M2)；严格对齐 C 版 `cmd_boolean`（仅接受 `on`/`off`/`yes`/`no`/`1`/`0`，拒绝 `y`/`n`/`true`/`false` 返回 `2`） |
| `http_proxy`（配置/环境） | `HTTP_PROXY` | Proxy URL | HTTP 请求代理地址（配置项优先于环境变量，支持 `http://`、`socks5://`、`socks5h://`） | M1 / M2 | `tests/transport.rs`, `tests/config.rs` | 已实现 (M1b/M2)；支持裸 `host:port` 简写与空字符串覆盖环境变量，忽略 `ALL_PROXY`；差异：非法显式代理退出码为 `2`（`ParseError`，C 版 `PROXERR` 为 `8`），绝不静默回退直连 |
| `https_proxy`（配置/环境） | `HTTPS_PROXY` | Proxy URL | HTTPS 请求代理地址（支持 HTTP CONNECT、`socks5://`、`socks5h://`） | M1 / M2 | `tests/transport.rs`, `tests/config.rs` | 已实现 (M1b/M2)；忽略 `ALL_PROXY`，支持大小写环境变量与每跳独立路由计算 |
| `ftp_proxy`（配置/环境） | `FTP_PROXY`, `FTPS_PROXY` | Proxy URL | FTP/FTPS 请求代理地址（HTTP 代理转发；禁止 SOCKS5） | M7a | `tests/ftp.rs` | 已实现 (M7a)；配置 `ftp_proxy` 优先于 `FTP_PROXY`/`FTPS_PROXY`，支持 HTTP/HTTPS 正向代理转发与 `no_proxy` 绕过，遇到 `socks5://`/`socks5h://` 立即返回退出码 `8`（零连接、不回退直连） |
| `no_proxy`（配置/环境） | `NO_PROXY` | 主机/后缀列表 | 命中排除列表的目标绕过代理直连 | M2 | `tests/cli.rs`, `tests/config.rs` | 已实现 (M2)；对齐 C 版 `defaults` 注入、`cmd_vector` 追加/空值清空与 `sufmatch` 边界，并扩展支持 `*` 通配、IPv6 方括号归一化与可选 `:port` |
| `socks5://` 代理方案 | 无 | `[user:pass@]host[:port]` | 默认端口 `1080`；本机解析目标域名并发送 IPv4/IPv6（ATYP `0x01`/`0x04`）至代理；支持免认证与用户名密码认证；失败不直连回退 | M1 | `tests/transport.rs`, `tests/config.rs` | 已实现 (M1b/M2)；默认端口 `1080`，本地解析 + 原域名 SNI 已验证 |
| `socks5h://` 代理方案 | 无 | `[user:pass@]host[:port]` | 默认端口 `1080`；本机不解析目标域名，直接发送域名（ATYP `0x03`）与目标端口交由代理解析；支持免认证与用户名密码认证；失败不直连回退 | M1 | `tests/baseline.rs::rwget_matches_frozen_socks5h_remote_domain_fixture`, `tests/baseline.rs::c_reference_baseline_6_socks5h_remote_domain`, `tests/transport.rs`, `tests/config.rs`, `tests/download.rs` | 已实现 (M1b/M2/M3)；默认端口 `1080`，零本地目标 DNS 查询 + `ATYP=0x03`、编译后 `wget.exe` 冻结基线与跨跳重算路由均已验证 |
| SOCKS5/5H 协议门控 | 无 | 非 HTTP/HTTPS 目标 | 拒绝非 HTTP/HTTPS 目标走 SOCKS5/5H 代理，记录错误并返回 `PROXERR`（退出码 `8`） | M1 / M2 / M7a | `tests/transport.rs`, `tests/cli.rs`, `tests/config.rs`, `tests/ftp.rs` | 已实现 (M1b/M2/M7a)；`ftp://`/`ftps://` 走 SOCKS5/5H 严格返回 `ServerError`（`8`，对齐 C 版 `PROXERR` 且零连接、零回退）；其他未支持协议（如 `gopher://`/`file://`）在写盘建连前返回 `ProtocolError`（`7`） |
| Windows 配置查找顺序 | `WGETRC`, `SYSTEM_WGETRC` | 环境变量与文件 | 先读 `SYSTEM_WGETRC`，随后在 `WGETRC`、`$HOME/.wgetrc`（按 `HOME` -> `USERPROFILE` -> `HOMEDRIVE`+`HOMEPATH` -> EXE 目录查找）与 `<exe_dir>\wget.ini` 中择一加载；显式 `WGETRC` 不可读退出 `1` | M2 | `tests/baseline.rs::rwget_matches_frozen_config_conflict_fixture`, `tests/config.rs` | 已实现 (M2)；严格对齐 C 版 `init.c::home_dir` 空值边界（`HOME=""` 抑制回退至 `USERPROFILE` 等但仍允许 `<exe_dir>\wget.ini` 兜底，`USERPROFILE=""` 与空 `HOMEDRIVE`/`HOMEPATH` 正常顺延），`<exe_dir>\wget.ini` 查找不受工作目录影响 |
| Windows 根证书信任链 | `windows-root-ca` | 系统证书存储 | HTTPS 验证自动加载 Windows 根证书库，未知 CA 与主机名不匹配退出 `5` | M1 / M6 | `tests/transport.rs`, `tests/web.rs`, M6 外网 HTTP/SOCKS5H 代理复验 | 已实现 (M1a/M6)；通过 `rustls-native-certs`/`schannel` 加载 Windows 系统根证书库，未知 CA 与主机名不匹配退出 `5`，已通过本机代理下载 `https://ftp.gnu.org/gnu/wget/wget-1.20.3.tar.gz` 真实 TLS 校验 |
| 静态 IRI / IDN 支持 | `+iri` | Unicode 域名/路径 | 域名按 IDNA 转 Punycode 供 DNS/TLS/代理使用，路径按编码规范处理 | M5 | `tests/web.rs` | 已实现 (M5)；UTS #46 Punycode 供 SOCKS5H（`ATYP=0x03`）/TLS SAN/`no_proxy` 使用，传输层 UTF-8 百分号编码，落盘解码 Unicode 文件名 |
| 静态 PSL Cookie 校验 | `+psl` | `Set-Cookie` 域 | 拒绝为公共后缀设置 Cookie，不依赖外部 `libpsl` DLL | M5 | `tests/web.rs` | 已实现 (M5)；内置纯 Rust `psl` crate（Mozilla PSL），拒绝 ICANN 与 Private 公共后缀（`com`/`co.uk`/`com.cn`/`org`/`net`/`github.io` 等），零原生 DLL 依赖 |
| 独立单文件双名称交付 | `wget.exe`, `wget-socks5h.exe` | Windows x64 构建产物 | 两个内容同哈希 EXE，仅依赖目标 Windows 自带系统 DLL，无额外 MinGW/OpenSSL 运行时 DLL | M6 | `scripts/package.ps1`, `scripts/verify.ps1` | 已实现 (M6)；`dist\wget.exe` 与 `dist\wget-socks5h.exe` 逐字节同哈希，PE32+ 仅导入 12 个 Windows OS 系统 DLL，经剥离开发工具 `PATH` 的独立沙箱与含中文和空格路径干净副本验收通过 |

### 2.14 rwget 扩展选项（原版 GNU Wget 不具备的能力）

这些选项属于 `rwget` 在原版 GNU Wget 1.20.3 之外新增的扩展功能，不计入上文的 151 个兼容选项。默认全部关闭；不指定时，下载仍保持串行、单连接、HTTP/1.1。详细用法和限制见 [usage.md](usage.md#parallel-downloads-checksums-and-http-versions)。

| 选项 | 输入 | 默认 | 自动化用例 | 行为与状态 |
| --- | --- | --- | --- | --- |
| `--jobs` | 1 至 32 | `1` | `tests/parallel.rs` | 已实现；配置键 `jobs`。只并行文件名互不冲突、无请求体的普通 HTTP(S) GET，其余批次串行并提示一次原因。共用 Cookie、HSTS、`--limit-rate` 总额和 32 个在途请求上限 |
| `--segments` | 1 至 16 | `1` | `tests/segments.rs` | 已实现；配置键 `segments`。仅限无请求体的普通 HTTP(S) GET，要求强 `ETag` 与精确区间，文件不小于 8 MiB，每段不小于 1 MiB。不满足时退回单连接并提示一次原因；版本或区间矛盾退出 `8`，旧文件不变。段内断流从已接收位置继续，不支持跨进程恢复 |
| `--sha256` | 64 位十六进制 | 无 | `tests/checksum.rs` | 已实现；仅命令行，逐个对应 URL。提交前校验，覆盖新建、续传、已完整和跳过的文件，含 FTP 与经 HTTP 代理的 FTP。不符退出 `8` 且不重试，既有目标与 `-c` 续传进度逐字节保留；数量不符或无法校验的组合退出 `2` |
| `--http-version` | `1.1`、`auto`、`2`、`3` | `1.1` | `tests/http2.rs`, `tests/http3.rs` | 已实现；配置键 `http_version`。`2` 和 `3` 不降级，协议不可用退出 `7`。HTTP/3 仅限直连 HTTPS 的无请求体 GET 与 HEAD，经代理时在解析域名前退出 `7` 并提示改用 `--http-version=2`（保留代理）或 `--no-proxy`（直连），需要默认编译特性 `http3` |

- 以上选项的格式错误和静态冲突统一退出 `2`，与 GNU Wget 风格冲突（如 `-N -nc` 退出 `1`）不同。
- 强制 `--http-version=2` 时，服务器收到数据后直接断开与网络故障无法区分，因此退出 `4` 并按 `-t` 重试。
- 自动化用例目前在 Windows x86_64 GNU 上通过。Linux x86_64 与 ARM64 以持续集成的运行结果为准。
