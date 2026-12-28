# rwget

[English](README.md) · [详细用法](docs/usage.md) · [兼容性清单](docs/compatibility.md) · [MIT 许可证](LICENSE)

**rwget** 是用 Rust 编写的 Windows x64 命令行下载工具。编译后只需一个 `wget.exe`，就能下载文件、镜像网站、保存 WARC 网页档案。运行时只依赖 Windows 系统 DLL。

项目沿用 GNU Wget 1.20.3 常见的命令行用法，并提供 SOCKS5H 代理支持。它是独立实现，与 GNU Wget 的部分行为存在差异，详见[兼容性清单](docs/compatibility.md)。

## 从源码开始

准备 PowerShell 7、Git 和 rustup，并把 MinGW-w64 的 `gcc.exe`、`dlltool.exe` 所在目录加入 `PATH`。仓库中的 [rust-toolchain.toml](rust-toolchain.toml) 指定了 Rust GNU 工具链版本。

```powershell
git clone https://github.com/duojiwu58-boop/rwget.git
cd rwget
cargo build --release --locked
.\target\release\wget.exe --version
.\target\release\wget.exe -O example.html https://example.com/
```

看到 `rwget 0.1.0`，并且当前目录出现 `example.html`，说明下载成功。

如需在任意目录使用，先用 `Get-Command wget.exe -All` 查看现有版本，再把 `target\release\wget.exe` 复制到用户 `PATH` 中的目录。若已有同名程序，先备份。Windows PowerShell 5.1 内置了 `wget` 别名，建议明确输入 `wget.exe`。

## 常用场景

以下命令假定已将程序加入 `PATH`。请将示例网址、代理地址和端口换成实际值。

```powershell
# 断点续传，最多尝试 5 次，超时 30 秒
wget.exe -c -t 5 -T 30 https://example.com/archive.zip

# 交给 SOCKS5H 代理解析目标域名
wget.exe -e https_proxy=socks5h://127.0.0.1:1080 https://example.com/

# 批量下载，urls.txt 每行一个网址
wget.exe -i urls.txt -P downloads

# 镜像两层文档目录，下载页面资源并改写链接，方便离线查看
wget.exe -r -l 2 -p -k -np -E https://example.com/docs/

# 保存 WARC 网页档案及 CDX 索引
wget.exe --warc-file=capture --warc-cdx https://example.com/
```

## 使用提示

- **续传**　`-c` 下载中断后，保留同目录的 `.rwget.part` 和 `.rwget.state` 文件，重新执行原命令。服务器明确返回不同的资源验证器时，程序会拒绝拼接。
- **代理**　HTTP 和 HTTPS 支持 HTTP、SOCKS5 和 SOCKS5H 代理。`socks5://` 由本机解析目标域名，`socks5h://` 由代理解析。代理握手失败时会停止请求。
- **FTP 和 FTPS**　支持主动与被动模式、目录列表和时间戳检查。FTP 和 FTPS 不支持 SOCKS 代理。
- **配置**　可以使用用户目录下的 `.wgetrc` 或程序旁的 `wget.ini`。排查配置问题时，可用 `--no-config --no-proxy` 同时排除配置文件和代理的影响。
- **归档**　WARC 可以包含响应正文和私有数据。反馈问题前，请清理日志或档案中的密码、Cookie 和内部网址。

## 测试与打包

```powershell
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
.\scripts\package.ps1
.\scripts\verify.ps1
```

常规测试使用本地样本和回环服务器。可选的对照测试需要另行提供参考程序。打包脚本在 `dist` 下生成 `wget.exe`、内容相同的备用名称 `wget-socks5h.exe` 和校验文件 `SHA256SUMS.txt`。日常使用只需保留一个 EXE。

欢迎提交问题和改进。反馈时请附上版本号、最小复现命令、预期结果和实际退出码。

## 许可证

项目采用 [MIT 许可证](LICENSE)。第三方依赖和内嵌数据各自保留原有许可，详见[第三方声明](THIRD_PARTY_NOTICES.md)。
