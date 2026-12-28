# rwget — Wget rewritten in Rust with native SOCKS5 support

[简体中文](README.zh-CN.md) · [Usage guide](docs/usage.md) · [Compatibility matrix](docs/compatibility.md) · [MIT license](LICENSE)

**rwget** is an independent **Rust rewrite of Wget** for Windows x64. It keeps familiar GNU Wget commands and adds **built-in SOCKS5 and SOCKS5H proxy support** for HTTP and HTTPS downloads.

A single `wget.exe` handles both proxy modes. Use `socks5://` to resolve the destination hostname on your computer or `socks5h://` to let the proxy resolve it.

```powershell
# SOCKS5 — local DNS
wget.exe -e https_proxy=socks5://127.0.0.1:1080 https://example.com/

# SOCKS5H — proxy-side DNS
wget.exe -e https_proxy=socks5h://127.0.0.1:1080 https://example.com/
```

Replace `127.0.0.1:1080` with your SOCKS5 proxy address. For an HTTP URL, set `http_proxy` instead of `https_proxy`. See the [proxy guide](docs/usage.md#http-socks5-and-socks5h-proxies) for configuration examples.

The standalone executable also supports resumable downloads, website mirroring, and WARC archives. Run `wget.exe --version` to check that your shell found rwget.

## Quick start

Use PowerShell 7 with Git, Rust installed via rustup, and MinGW-w64 `gcc.exe` and `dlltool.exe` on `PATH`. The repository pins the Rust GNU toolchain in [rust-toolchain.toml](rust-toolchain.toml).

```powershell
git clone https://github.com/duojiwu58-boop/rwget.git
cd rwget
cargo build --release --locked
.\target\release\wget.exe --version
.\target\release\wget.exe -O example.html https://example.com/
```

To use it from any directory, copy `target\release\wget.exe` to a directory on your user `PATH`. Check `Get-Command wget.exe -All` before replacing any existing tool. Windows PowerShell 5.1 reserves `wget` as an alias, so use `wget.exe` there.

## Everyday commands

The examples below assume `wget.exe` is on `PATH`. Replace the sample URLs with your own.

```powershell
# Resume a file, retry up to five attempts, and set a 30-second timeout
wget.exe -c -t 5 -T 30 https://example.com/archive.zip

# Read one URL per line and save the files under downloads
wget.exe -i urls.txt -P downloads

# Mirror two levels of a documentation tree and rewrite links for offline use
wget.exe -r -l 2 -p -k -np -E https://example.com/docs/

# Save an HTTP exchange and its CDX index
wget.exe --warc-file=capture --warc-cdx https://example.com/
```

## Behavior worth knowing

| Area | Behavior |
| --- | --- |
| HTTP and HTTPS | Supports redirects, cookies, HSTS, authentication, compression, and TLS using Windows trust roots by default. |
| Proxies | HTTP forwarding and CONNECT, SOCKS5 with local DNS, or SOCKS5H with proxy-side DNS. A failed proxy handshake stops the request. |
| Files and retries | File downloads are staged before replacement. Interrupted `-c` downloads can leave `.rwget.part` and `.rwget.state` files. Keep both to resume. |
| FTP and FTPS | Supports active and passive transfers, directory listings, and timestamp checks. SOCKS proxies are unsupported for FTP and FTPS. |
| Compatibility | Some options differ from GNU Wget. For example, legacy character encodings are accepted with a warning and no transcoding. See the [detailed notes](docs/compatibility.md). |

## Development

```powershell
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
.\scripts\package.ps1
.\scripts\verify.ps1
```

The default tests use local fixtures and loopback servers. Optional comparison tests require a separately supplied reference executable. Packaging creates `dist\wget.exe`, a byte-identical `wget-socks5h.exe` alias, and a SHA-256 manifest. Verification checks the hashes, Windows DLL imports, and standalone behavior in an isolated environment.

For a bug report, include the version, a minimal command, the expected result, and the actual exit code. Remove credentials, cookies, and private URLs before posting logs or archives.

## License

The project is released under the [MIT License](LICENSE). Dependencies and embedded data retain their own licenses. See [third-party notices](THIRD_PARTY_NOTICES.md).
