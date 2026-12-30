# rwget — 用 Rust 重写 Wget，原生支持 SOCKS5

[English](README.md) · [详细用法](docs/usage.md) · [兼容性清单](docs/compatibility.md) · [MIT 许可证](LICENSE)

**rwget 用 Rust 重写了 Wget，并为 HTTP 和 HTTPS 下载新增了原生 SOCKS5 代理支持。** 项目保留了 GNU Wget 常用的命令行参数，支持 **Windows x86_64、Linux x86_64 和 Linux ARM64**。

两种代理模式内置于同一个程序。以下示例在 Windows 使用 `wget.exe`，在 Linux 可换成 `./target/release/wget`。用 `socks5://` 时，由本机解析目标域名。用 `socks5h://` 时，由代理服务器解析目标域名。

```powershell
# SOCKS5，使用本机 DNS
wget.exe -e https_proxy=socks5://127.0.0.1:1080 https://example.com/

# SOCKS5H，使用代理端 DNS
wget.exe -e https_proxy=socks5h://127.0.0.1:1080 https://example.com/
```

将 `127.0.0.1:1080` 换成你的 SOCKS5 代理地址。下载 HTTP 网址时，把 `https_proxy` 换成 `http_proxy`。更多示例见[代理配置指南](docs/usage.md#http-socks5-and-socks5h-proxies)。

在原版 GNU Wget 之外，rwget 还新增了原版不具备的能力：多文件并行下载（`--jobs`）、单文件多连接分段下载（`--segments`）、落盘前自动校验 SHA-256（`--sha256`），以及 HTTP/2 与 HTTP/3 支持（`--http-version`）。这些 [rwget 扩展功能](docs/usage.md#parallel-downloads-checksums-and-http-versions) 默认全部关闭，不指定时仍保持串行、单连接和 HTTP/1.1。

还可以断点续传、镜像网站和保存 WARC 网页档案。与 GNU Wget 1.20.3 的行为差异见[兼容性清单](docs/compatibility.md)。

## 从源码开始

[持续集成](https://github.com/duojiwu58-boop/rwget/actions/workflows/ci.yml) 在以下三个平台上分别编译并运行测试。

| 平台 | Rust 目标 | 程序路径 |
| --- | --- | --- |
| Windows x86_64 | `x86_64-pc-windows-gnu` | `target\release\wget.exe` |
| Linux x86_64 | `x86_64-unknown-linux-gnu` | `target/release/wget` |
| Linux ARM64 | `aarch64-unknown-linux-gnu` | `target/release/wget` |

### Linux

准备 Git、rustup、本机 C 编译器和链接器，并安装系统 CA 证书包。两种 Linux 架构都使用 glibc，在对应架构的机器上运行相同命令即可。

```sh
git clone https://github.com/duojiwu58-boop/rwget.git
cd rwget
cargo build --release --locked
./target/release/wget --version
./target/release/wget -O example.html https://example.com/
# 可选，本机已有 SOCKS5 代理时使用
./target/release/wget -e https_proxy=socks5h://127.0.0.1:1080 -O proxy.html https://example.com/
```

建议使用独立名称安装，保留系统自带的 `wget`。

```sh
install -Dm755 target/release/wget "$HOME/.local/bin/rwget"
"$HOME/.local/bin/rwget" --version
```

### Windows

准备 PowerShell 7、Git 和 rustup，并把 MinGW-w64 的 `gcc.exe`、`dlltool.exe` 所在目录加入 `PATH`。以下命令为当前会话选择 GNU 工具链。

```powershell
git clone https://github.com/duojiwu58-boop/rwget.git
cd rwget
rustup toolchain install 1.97.1-x86_64-pc-windows-gnu
$env:RUSTUP_TOOLCHAIN = '1.97.1-x86_64-pc-windows-gnu'
cargo build --release --locked
.\target\release\wget.exe --version
.\target\release\wget.exe -O example.html https://example.com/
```

看到 `rwget 0.1.0`，并且当前目录出现 `example.html`，说明下载成功。

如需在任意目录使用，先用 `Get-Command wget.exe -All` 查看现有版本，再把 `target\release\wget.exe` 复制到用户 `PATH` 中的目录。若已有同名程序，先备份。Windows PowerShell 5.1 内置了 `wget` 别名，建议明确输入 `wget.exe`。

## 常用场景

以下 PowerShell 命令假定已将程序加入 `PATH`。Linux 用户可将 `wget.exe` 换成上一步安装的 `rwget`。请将示例网址换成实际值。

```powershell
# 断点续传，最多尝试 5 次，超时 30 秒
wget.exe -c -t 5 -T 30 https://example.com/archive.zip

# 批量下载，urls.txt 每行一个网址
wget.exe -i urls.txt -P downloads

# 最多四个文件同时下载
wget.exe --jobs=4 -i urls.txt -P downloads

# 用四个连接下载同一个大文件，校验通过后才保存
wget.exe --segments=4 --sha256=<64 位十六进制摘要> https://example.com/archive.zip

# 镜像两层文档目录，下载页面资源并改写链接，方便离线查看
wget.exe -r -l 2 -p -k -np -E https://example.com/docs/

# 保存 WARC 网页档案及 CDX 索引
wget.exe --warc-file=capture --warc-cdx https://example.com/
```

## 使用提示

- **续传**　`-c` 下载中断后，保留同目录的 `.rwget.part` 和 `.rwget.state` 文件，重新执行原命令。按 Ctrl+C 会保存已收到的全部数据；进程被强制结束时，最多丢失最近几秒的进度。服务器明确返回不同的资源验证器时，程序会拒绝拼接。
- **并行与分段**　`--jobs` 只对文件名互不冲突的普通 HTTP(S) 下载生效，`--segments` 需要服务器支持区间请求并返回强 ETag。条件不满足时照常下载，并说明原因。`-c` 续传固定使用单个连接。
- **校验**　每个网址对应一个 `--sha256`，按顺序填写。摘要不符时退出码为 8，已有文件和备份保持不变。
- **HTTP 版本**　默认使用 HTTP/1.1。`--http-version=2` 或 `3` 表示必须使用该版本，不会自动降级。HTTP/3 仅支持直连 HTTPS 的无请求体 GET 与 HEAD，不能与代理一起使用（需保留代理请用 `--http-version=2`，或加 `--no-proxy` 直连）。
- **代理**　除 SOCKS5 和 SOCKS5H 外，还支持 HTTP 代理。代理握手失败时会停止请求，不会自动改为直连。
- **FTP 和 FTPS**　支持主动与被动模式、目录列表和时间戳检查。FTP 和 FTPS 不支持 SOCKS 代理。
- **配置**　可以使用用户目录下的 `.wgetrc` 或程序旁的 `wget.ini`。排查配置问题时，可用 `--no-config --no-proxy` 同时排除配置文件和代理的影响。
- **归档**　WARC 可以包含响应正文和私有数据。反馈问题前，请清理日志或档案中的密码、Cookie 和内部网址。

## 测试与打包

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo test --locked --no-default-features
```

第二条测试命令覆盖不含默认特性 `http3` 的构建。

Linux 编译发布版后，运行 `python3 scripts/verify-linux.py` 验证架构、文件下载和标准输出。Windows 则在 PowerShell 中运行以下脚本。

```powershell
.\scripts\package.ps1
.\scripts\verify.ps1
```

常规测试使用本地样本和回环服务器。可选的对照测试需要另行提供参考程序。Windows 打包脚本在 `dist` 下生成 `wget.exe`、内容相同的备用名称 `wget-socks5h.exe` 和校验文件 `SHA256SUMS.txt`。日常使用只需保留一个 EXE。

欢迎提交问题和改进。反馈时请附上版本号、最小复现命令、预期结果和实际退出码。

## 许可证

项目采用 [MIT 许可证](LICENSE)。第三方依赖和内嵌数据各自保留原有许可，详见[第三方声明](THIRD_PARTY_NOTICES.md)。
