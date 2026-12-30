# rwget — Wget rewritten in Rust with native SOCKS5 support

[简体中文](README.zh-CN.md) · [Usage guide](docs/usage.md) · [Compatibility matrix](docs/compatibility.md) · [MIT license](LICENSE)

**rwget** is an independent **Rust rewrite of Wget** for **Windows x86_64, Linux x86_64, and Linux ARM64**. It keeps familiar GNU Wget commands and adds **built-in SOCKS5 and SOCKS5H proxy support** for HTTP and HTTPS downloads.

Both proxy modes are built into the same executable. Use `wget.exe` on Windows or `./target/release/wget` on Linux in the examples below. Use `socks5://` to resolve the destination hostname on your computer or `socks5h://` to let the proxy resolve it.

```powershell
# SOCKS5 — local DNS
wget.exe -e https_proxy=socks5://127.0.0.1:1080 https://example.com/

# SOCKS5H — proxy-side DNS
wget.exe -e https_proxy=socks5h://127.0.0.1:1080 https://example.com/
```

Replace `127.0.0.1:1080` with your SOCKS5 proxy address. For an HTTP URL, set `http_proxy` instead of `https_proxy`. See the [proxy guide](docs/usage.md#http-socks5-and-socks5h-proxies) for configuration examples.

Beyond GNU Wget, rwget adds features that original Wget does not have: multi-file parallel downloads (`--jobs`), single-file segmented downloads (`--segments`), automatic pre-commit SHA-256 verification (`--sha256`), and HTTP/2 & HTTP/3 support (`--http-version`). These [rwget extensions](docs/usage.md#parallel-downloads-checksums-and-http-versions) stay off unless you ask for them, keeping default runs sequential, single-stream, and HTTP/1.1.

The downloader also supports resumable downloads, website mirroring, and WARC archives. The `--version` output identifies rwget, the operating system, and the CPU architecture.

## Quick start

[Native CI](https://github.com/duojiwu58-boop/rwget/actions/workflows/ci.yml) builds and runs the test suite on each platform.

| Platform | Rust target | Executable |
| --- | --- | --- |
| Windows x86_64 | `x86_64-pc-windows-gnu` | `target\release\wget.exe` |
| Linux x86_64 | `x86_64-unknown-linux-gnu` | `target/release/wget` |
| Linux ARM64 | `aarch64-unknown-linux-gnu` | `target/release/wget` |

### Linux

Use Git, rustup, a native C compiler and linker, and the system CA bundle. On either Linux architecture, build on the target machine with the same commands.

```sh
git clone https://github.com/duojiwu58-boop/rwget.git
cd rwget
cargo build --release --locked
./target/release/wget --version
./target/release/wget -O example.html https://example.com/
# Optional, if a SOCKS5 proxy is listening locally
./target/release/wget -e https_proxy=socks5h://127.0.0.1:1080 -O proxy.html https://example.com/
```

These builds use glibc. To keep an existing system `wget`, install under a distinct name with `install -Dm755 target/release/wget "$HOME/.local/bin/rwget"` and run `"$HOME/.local/bin/rwget" --version`.

### Windows

Use PowerShell 7, Git, rustup, and MinGW-w64 `gcc.exe` and `dlltool.exe` on `PATH`. Select the GNU toolchain for this session.

```powershell
git clone https://github.com/duojiwu58-boop/rwget.git
cd rwget
rustup toolchain install 1.97.1-x86_64-pc-windows-gnu
$env:RUSTUP_TOOLCHAIN = '1.97.1-x86_64-pc-windows-gnu'
cargo build --release --locked
.\target\release\wget.exe --version
.\target\release\wget.exe -O example.html https://example.com/
```

To use it from any directory, copy `target\release\wget.exe` to a directory on your user `PATH`. Check `Get-Command wget.exe -All` before replacing any existing tool. Windows PowerShell 5.1 reserves `wget` as an alias, so use `wget.exe` there.

## Everyday commands

These PowerShell examples assume `wget.exe` is on `PATH`. On Linux, use the path to the binary you built. Replace the sample URLs with your own.

```powershell
# Resume a file, retry up to five attempts, and set a 30-second timeout
wget.exe -c -t 5 -T 30 https://example.com/archive.zip

# Read one URL per line and save the files under downloads
wget.exe -i urls.txt -P downloads

# Download up to four files at once
wget.exe --jobs=4 -i urls.txt -P downloads

# Fetch one large file over four connections and check it before saving
wget.exe --segments=4 --sha256=<64 hex digits> https://example.com/archive.zip

# Mirror two levels of a documentation tree and rewrite links for offline use
wget.exe -r -l 2 -p -k -np -E https://example.com/docs/

# Save an HTTP exchange and its CDX index
wget.exe --warc-file=capture --warc-cdx https://example.com/
```

## Behavior worth knowing

| Area | Behavior |
| --- | --- |
| HTTP and HTTPS | Supports redirects, cookies, HSTS, authentication, compression, and TLS using system trust roots by default. |
| Proxies | HTTP forwarding and CONNECT, SOCKS5 with local DNS, or SOCKS5H with proxy-side DNS. A failed proxy handshake stops the request. |
| Files and retries | File downloads are staged before replacement. Interrupted `-c` downloads can leave `.rwget.part` and `.rwget.state` files. Keep both to resume. Ctrl+C saves all received data; a killed process loses at most the last few seconds. |
| FTP and FTPS | Supports active and passive transfers, directory listings, and timestamp checks. SOCKS proxies are unsupported for FTP and FTPS. |
| Compatibility | Some options differ from GNU Wget. For example, legacy character encodings are accepted with a warning and no transcoding. See the [detailed notes](docs/compatibility.md). |

## Development

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo test --locked --no-default-features
```

The second test run covers a build without the default `http3` feature.

On Linux, run `python3 scripts/verify-linux.py` after the release build. On Windows, run the following from PowerShell.

```powershell
.\scripts\package.ps1
.\scripts\verify.ps1
```

The default tests use local fixtures and loopback servers. Optional comparison tests require a separately supplied reference executable. Windows packaging creates `dist\wget.exe`, a byte-identical `wget-socks5h.exe` alias, and a SHA-256 manifest. Verification checks the hashes, Windows DLL imports, and standalone behavior in an isolated environment.

For a bug report, include the version, a minimal command, the expected result, and the actual exit code. Remove credentials, cookies, and private URLs before posting logs or archives.

## License

The project is released under the [MIT License](LICENSE). Dependencies and embedded data retain their own licenses. See [third-party notices](THIRD_PARTY_NOTICES.md).
