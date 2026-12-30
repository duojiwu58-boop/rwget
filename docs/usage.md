# rwget usage guide

[English overview](../README.md) · [简体中文](../README.zh-CN.md) · [Compatibility matrix](compatibility.md)

rwget rewrites Wget in Rust and adds native SOCKS5 support for HTTP and HTTPS. Jump to [SOCKS5 and SOCKS5H examples](#http-socks5-and-socks5h-proxies) to choose where the destination hostname is resolved.

## Native builds on Linux x86_64 and ARM64

Run the same commands on either architecture using rustup, a native C toolchain, and system CA certificates. On Ubuntu the development packages are `build-essential` and `ca-certificates`. The verification script also needs Python 3. The native GNU build links to glibc, so build on a compatible distribution.

```sh
cargo build --locked --release
./target/release/wget --version
cargo test --locked
python3 scripts/verify-linux.py
```

The script checks ELF architecture and runs a temporary copy against a local HTTP server. It verifies a Unicode filename, binary stdout, and preservation of an existing file on a 404. It accepts an optional executable path if you use a custom Cargo target directory.

Use `./target/release/wget` in place of `.\dist\wget.exe` in the examples. For instance, these commands download through the same SOCKS proxy with different DNS settings.

```sh
./target/release/wget --no-config -e https_proxy=socks5://127.0.0.1:1080 https://example.com/
./target/release/wget --no-config -e https_proxy=socks5h://127.0.0.1:1080 https://example.com/
```

On Linux, `-O /dev/null` consumes the download without creating a file. For a pipe, use `-O -`. The same portable naming rules apply to mirrors on all hosts. Linux limits automatically generated path components to 200 UTF-8 bytes, leaving space for numbered files and resume metadata. New cookie jars, HSTS files, and resume state files are created with owner-only permissions. FTP `--preserve-permissions` applies the remote rwx bits.

## Prerequisites & Building on Windows (GNU Toolchain)

### Prerequisites

1. **PowerShell 7+** (`pwsh.exe`).
2. **Rust GNU toolchain `1.97.1-x86_64-pc-windows-gnu`** — [rust-toolchain.toml](../rust-toolchain.toml) pins the version across platforms. To choose the Windows GNU host for this shell, run

   ```powershell
   rustup toolchain install 1.97.1-x86_64-pc-windows-gnu
   $env:RUSTUP_TOOLCHAIN = '1.97.1-x86_64-pc-windows-gnu'
   ```

3. **MinGW-w64 `x86_64` tools (`gcc.exe`, `dlltool.exe`) on `PATH`** — required during compilation of native/assembly components in `ring` and `windows-sys` on the `x86_64-pc-windows-gnu` target. You can prepend your MinGW `bin` folder to the current PowerShell session only:

   ```powershell
   $env:PATH = "<path-to-mingw64>\bin;$env:PATH"
   ```

4. *(Optional, only when fetching uncached crates from crates.io)* Set session-scoped proxy variables before running Cargo. Do **not** persist proxy variables globally; automated tests isolate child processes from host proxy settings.

   ```powershell
   $env:HTTP_PROXY = 'http://127.0.0.1:1080'
   $env:HTTPS_PROXY = $env:HTTP_PROXY
   $env:NO_PROXY = 'localhost,127.0.0.1,::1'
   ```

### Build, Test, Package & Verify (Offline `--locked`)

Once crates are cached, all verification and packaging steps run 100% offline:

```powershell
# Format, lint, and full offline test suite
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked

# Build release binary and stage dist\wget.exe, dist\wget-socks5h.exe, dist\SHA256SUMS.txt
.\scripts\package.ps1

# Verify hashes, PE32+ x64 system-DLL-only imports, and standalone EXE behavior under stripped PATH
.\scripts\verify.ps1
```

For Windows packaging, the script defaults to the GNU toolchain unless you specify `RUSTUP_TOOLCHAIN` or `-Target`. Windows builds may import system [Universal CRT](https://learn.microsoft.com/en-us/cpp/windows/universal-crt-deployment) API sets depending on the MinGW toolchain.

`scripts/package.ps1` discovers the compiled `wget.exe` path from Cargo's JSON artifact messages, so it works transparently with default `target\release\wget.exe`, custom `CARGO_TARGET_DIR`, or an explicit `-Target` triple (as well as `-SkipBuild -BinaryPath <path>`). `scripts/verify.ps1` parses PE32+ import tables directly (cross-checking with `objdump` if available on `PATH` or `$env:OBJDUMP`) and runs both executables from an isolated temporary copy with `PATH` stripped to Windows system directories.

> **Note for non-ASCII source paths on MinGW-w64**: `rwget` builds and tests cleanly when the source directory contains spaces or non-ASCII (e.g., Chinese) characters, provided `CARGO_TARGET_DIR` points to an ASCII path (spaces in `CARGO_TARGET_DIR` are supported). MinGW Binutils `ld.exe` uses the legacy Windows ANSI codepage when opening object/archive paths passed by `rustc`, so setting `$env:CARGO_TARGET_DIR` to an ASCII folder avoids linker lookup failures if your checkout lives under a non-ASCII directory.

---

## Usage Examples

### Direct HTTPS Downloads

`rwget` verifies TLS certificates against the host's system trust store by default.

**PowerShell** (invoke `wget.exe` or `wget-socks5h.exe` explicitly to bypass the `wget` alias in Windows PowerShell 5.1):

```powershell
.\dist\wget.exe https://example.com/archive.tar.gz
.\dist\wget-socks5h.exe -O archive.tar.gz https://example.com/archive.tar.gz
```

**Command Prompt (CMD)**:

```bat
dist\wget.exe https://example.com/archive.tar.gz
dist\wget.exe -P downloads https://example.com/archive.tar.gz
```

### Configuration Files (`wget.ini`, `.wgetrc`, `WGETRC`, `--no-config`, `-e`)

Unless `--no-config` or `--config=FILE` is passed, `rwget` uses the same configuration order across hosts. On Linux, set `SYSTEM_WGETRC=/etc/wgetrc` explicitly to use a compatible system file.

1. `SYSTEM_WGETRC` (if set and existing), followed by **at most one** user config file:
   1. `WGETRC` environment variable (if set and non-empty; a missing/unreadable explicit `WGETRC` exits `1`).
   2. `<home_dir>\.wgetrc` (resolving `HOME`, then `USERPROFILE`, then `HOMEDRIVE`+`HOMEPATH`, then executable directory).
   3. `<exe_dir>\wget.ini` placed next to `wget.exe` / `wget-socks5h.exe` (discovered regardless of current working directory).

Example sibling `wget.ini` next to `wget.exe`:

```ini
use_proxy = on
http_proxy = socks5h://127.0.0.1:1080
https_proxy = socks5h://127.0.0.1:1080
no_proxy = localhost,127.0.0.1,::1,.corp.local
```

One-off overrides with `--no-config`, `--config`, or `-e` (applied strictly in argument order):

```powershell
# Ignore all config files (environment proxies still apply unless --no-proxy is given)
.\dist\wget.exe --no-config --no-proxy https://example.com/file.bin

# Load an explicit config file only (missing or malformed file exits 2)
.\dist\wget.exe --config=.\my-wget.ini https://example.com/file.bin

# Override directives inline
.\dist\wget.exe --no-config -e use_proxy=on -e https_proxy=socks5h://127.0.0.1:1080 https://example.com/file.bin
```

### HTTP, SOCKS5, and SOCKS5H Proxies

Choose the setting by the destination URL (`http_proxy` or `https_proxy`). The scheme in its value selects the proxy protocol. Both SOCKS modes work in the same `wget.exe` and support username/password authentication.

- `http://host:port` — HTTP forward proxy for HTTP targets and `CONNECT` tunneling for HTTPS targets.
- `socks5://host[:port]` (default port `1080`) — **local DNS resolution** (`ATYP=0x01`/`0x04` sent to proxy; TLS SNI & hostname check remain anchored to the original hostname).
- `socks5h://host[:port]` (default port `1080`) — **remote proxy DNS resolution** (zero local DNS lookup for the target host; hostname sent to proxy via `ATYP=0x03`).
- Failed proxy handshakes or rejections **never** silently fall back to a direct connection.

**PowerShell**:

```powershell
# HTTP proxy
.\dist\wget.exe --no-config -e use_proxy=on -e https_proxy=http://127.0.0.1:1080 https://example.com/file.zip

# SOCKS5 (local DNS)
.\dist\wget.exe --no-config -e use_proxy=on -e https_proxy=socks5://127.0.0.1:1080 https://example.com/file.zip

# SOCKS5H (remote proxy DNS) using a local proxy
.\dist\wget.exe --no-config -e use_proxy=on -e https_proxy=socks5h://127.0.0.1:1080 https://example.com/file.zip
```

**Command Prompt (CMD)**:

```bat
set https_proxy=socks5h://127.0.0.1:1080
dist\wget.exe --no-config https://example.com/file.zip

rem Bypass proxy for a single command:
dist\wget.exe --no-proxy https://example.com/file.zip
```

### Output Files, Standard Output, and Safe Resume (`-O`, `-O -`, `-c`)

```powershell
# Save to explicit file (written to a same-directory temp file and committed atomically)
.\dist\wget.exe -O release.zip https://example.com/release.zip

# Stream raw payload bytes to stdout (logs/errors go strictly to stderr; -q silences stderr)
.\dist\wget.exe -qO- https://example.com/data.json

# Safe resume with Range + If-Range validation, retries, timeouts, and rate limit
.\dist\wget.exe -c -t 5 -T 30 --limit-rate=500k -O large.bin https://example.com/large.bin
```

### Parallel Downloads, Checksums, and HTTP Versions

These options are rwget extensions. GNU Wget has no equivalent, and without them downloads stay sequential, single-stream, and HTTP/1.1. Except for `--sha256`, each can also be set in a configuration file as `jobs`, `segments`, or `http_version`.

```powershell
# Up to four separate files at once
.\dist\wget.exe --jobs=4 -i urls.txt -P downloads

# One large file as four ranges, checked before it replaces an existing copy
.\dist\wget.exe --segments=4 --sha256=ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad -O release.zip https://example.com/release.zip

# Two URLs with their digests in the same order
.\dist\wget.exe --jobs=2 --sha256=<digest of a.zip> --sha256=<digest of b.zip> https://example.com/a.zip https://example.com/b.zip

# Let HTTPS servers choose HTTP/2, or insist on HTTP/3; -S shows the version in use
.\dist\wget.exe --http-version=auto -S https://example.com/file.zip
.\dist\wget.exe --http-version=3 -S https://example.com/file.zip
```

| Option | Values | Notes |
| --- | --- | --- |
| `--jobs=N` | 1 to 32 | Starts downloads in input order. Log lines carry the URL number, such as `[2]`. |
| `--segments=N` | 1 to 16 | Applies to files of at least 8 MiB, with at least 1 MiB per segment. |
| `--sha256=HEX` | 64 hexadecimal digits | Once per URL, in input order (command line first, then `-i`). |
| `--http-version=V` | `1.1`, `auto`, `2`, `3` | `2` and `3` are mandatory: rwget fails instead of using another version. |

**`--jobs`** overlaps plain HTTP and HTTPS downloads. A batch stays sequential, with one message saying why, when its outputs could affect each other: `-O`, recursion, link conversion, `--delete-after`, WARC, `--wait`, `--quota`, methods other than GET, request bodies, FTP URLs, names taken from server responses (`-E`, `--content-disposition`, `--trust-server-names`), or URLs that would save to the same or related names. A running download only sees cookies from downloads that have already answered, so keep a login step in a separate command. `--limit-rate` applies to all transfers together, and at most 32 requests are in progress across all jobs and segments.

**`--segments`** first requests one byte. If the server answers with exact ranges and a strong `ETag`, the file is fetched in parallel; otherwise it is downloaded once as usual. Bytes of different versions are never combined: a change during the download exits `8` and keeps the old file. A broken segment continues from its last byte, but nothing is kept after the program ends. `-c`, `-N`, `--compression`, `--ignore-length`, `--save-headers`, `--content-on-error`, `--start-pos`, WARC, recursion, standard output, several URLs sharing one `-O FILE`, FTP, request bodies, and methods other than GET use one connection, with one message saying why.

**`--sha256`** checks the complete saved content, after decompression and including any resumed part, before backups are rotated or a file is replaced. A mismatch exits `8`, is not retried, and leaves earlier files and `-c` progress untouched. Files skipped by `-nc` or `-N` are checked too. Options that leave no complete file to check, such as `-O -`, `--spider`, `-r`, or `--delete-after`, exit `2`. Get digests from a source you trust: a digest from the download server itself only detects damaged transfers.

**`--http-version`** `auto` and `2` use HTTP/2 over TLS, also through HTTP and SOCKS proxies. `auto` stays with HTTP/1.1 for options that need it (`--no-http-keep-alive`, `--warc-file`, connection headers). With `2`, a refusal by the server exits `7` without a retry; a server that simply disconnects cannot be told apart from a network problem, so that exits `4` after the usual retries. `3` needs a direct HTTPS connection over UDP and GET or HEAD without a request body. Through a proxy it exits `7` before resolving the name and suggests `--http-version=2` (keeps the proxy) or `--no-proxy` (connects directly), and without an answer it gives up after `--connect-timeout`, or 20 seconds per address by default. `auto` never tries HTTP/3.

HTTP/3 is part of the default `http3` build feature. A build with `--no-default-features` exits `7` for `--http-version=3`.

### Cookies, Batch Input, POST, Compression, and Custom CA

```powershell
# Save and reuse Netscape cookies (with built-in Mozilla Public Suffix List enforcement)
.\dist\wget.exe --save-cookies=cookies.txt --keep-session-cookies https://example.com/login
.\dist\wget.exe --load-cookies=cookies.txt https://example.com/protected/file.bin

# Batch download from a file or stdin (sequential unless --jobs is given)
.\dist\wget.exe -i urls.txt -P downloads
Get-Content urls.txt | .\dist\wget.exe -i - -P downloads

# POST form data or file payload, optional gzip/deflate decoding, and custom PEM CA bundle
.\dist\wget.exe --post-data="key=value" --compression=auto --ca-certificate=.\corp-ca.pem https://api.example.com/submit
```

### FTP / FTPS, Recursive Mirroring, and WARC/1.0 Archiving

```powershell
# Passive FTP and explicit FTPS (SOCKS5/5H proxies are rejected with exit 8 for FTP/FTPS)
.\dist\wget.exe ftp://files.example.com/pub/release.bin
.\dist\wget.exe --ftps-implicit --ca-certificate=.\corp-ca.pem ftps://files.example.com:990/pub/release.bin

# Recursive site mirror with page requisites, robots.txt, and offline relative link conversion
.\dist\wget.exe -r -l 2 -p -k -K -np -E https://docs.example.com/guide/

# WARC/1.0 multi-member gzip archiving with CDX index and deduplication
.\dist\wget.exe --warc-file=capture --warc-cdx --warc-header="operator: local" https://example.com/
.\dist\wget.exe --warc-file=capture-2 --warc-dedup=capture.cdx https://example.com/

# Timestamping, custom HTTP methods, mTLS, and SPKI public-key pinning
.\dist\wget.exe -N --trust-server-names --content-disposition https://example.com/latest
.\dist\wget.exe --method=PUT --body-data='{"ok":true}' --save-headers https://api.example.com/item
.\dist\wget.exe --certificate=.\client.pem --private-key=.\client.key --pinnedpubkey="sha256//..." https://mtls.example.com/
```

---

## Coverage and known differences

The shared Rust implementation provides the following features on Windows and Linux. Platform-specific details are marked below.

- **Transport & TLS**: Streaming HTTP/HTTPS via `reqwest`/`tokio`/`rustls` (`ring`), native system CA store, custom `--ca-certificate`, HTTP forward/CONNECT, `socks5://` and `socks5h://` (unauthenticated & username/password, zero direct fallback), and standard Wget exit codes `0..=8`.
- **CLI & Config**: Ordered GNU-Wget-compatible argument parsing, `--config`/`--no-config`/`-e`, `SYSTEM_WGETRC`/`WGETRC`/`$HOME\.wgetrc`/`<exe_dir>\wget.ini`, per-hop proxy routing, `no_proxy`, and secret redaction across logs/errors/WARC (including bundled `-qe` clusters and URL passwords containing spaces).
- **Core Download & Output**: Redirect chains with `--max-redirect` and cross-origin credential stripping, Windows-safe naming & reserved device-name protection, atomic file commits, `-O`, `-O -`, `-P`, `-nc`, `--spider`, `-q`/`-v`/`-nv`, `--header`, `-U`, and `--referer`.
- **Resume, Retries & Limits**: Safe `-c` resume (`Range` + RFC 9110 `If-Range`, sidecar `.rwget.part`/`.rwget.state`, strict `206`/`200`/`416` validation with pre-write `ETag`/`Last-Modified` conflict rejection, `-N -c` `HEAD` splicing protection), `-t`, `--waitretry`, `--retry-connrefused`, `--retry-on-http-error`, `-T`/`--dns-timeout`/`--connect-timeout`/`--read-timeout`, and `--limit-rate`.
- **Web & Batch Features**: Session & Netscape cookies with static Mozilla PSL rejection, UTS #46 IDNA / Unicode paths, HSTS cache & upgrades, origin Basic & Digest (MD5/SHA-256) auth isolated from proxy credentials, `--post-data`/`--post-file`, `--compression`, and `-i` batch downloads.
- **rwget Extensions**: `--jobs`, `--segments`, `--sha256`, and `--http-version` with HTTP/2 and HTTP/3, all off by default. See [Parallel Downloads, Checksums, and HTTP Versions](#parallel-downloads-checksums-and-http-versions).
- **Windows packaging**: Reproducible `scripts/package.ps1` and offline `scripts/verify.ps1` producing identical `wget.exe` and `wget-socks5h.exe` with Windows system DLLs only.
- **FTP / FTPS**: Async FTP/FTPS (`PASV`/`EPSV`/`PORT`/`EPRT`, Unix/ISO/DOS listing & safe HTML index, `--no-remove-listing`, globbing/`--no-glob`/`--ignore-case`/`--retr-symlinks`/`--preserve-permissions`, `-N`/`-m` timestamping via UTC `LIST` + RFC 3659 `MDTM` & `--use-server-timestamps`, safe `-c` resume with `SIZE`/`MDTM`/over-delivery checks, explicit & implicit FTPS with `PBSZ`/`PROT P/C` & `--ftps-resume-ssl`, HTTP forward proxy with `-N`/WARC/headers, and strict exit-8 rejection of SOCKS5/5H proxies across direct, glob, recursive `LIST`, and `--follow-ftp`).
- **Recursive Mirroring & Offline Conversion**: BFS crawling with cycle deduplication, `-r`/`-l`/`-m`/`-p`/`-k`/`-K`/`--convert-file-only`/`-E`, `robots.txt` (in-memory under `--spider`/`--delete-after`/`-nc`/read-only) & `<meta name="robots" content="nofollow">`, HTML/CSS byte-span extraction, `-A`/`-R`/`--accept-regex`/`--reject-regex`/`-D`/`--exclude-domains`/`-H`/`-L`/`-np`/`-I`/`-X`/`--https-only`/`--follow-ftp`/`--rejected-log`, directory layout controls (`-nd`/`-x`/`-nH`/`--protocol-directories`/`--cut-dirs`), safe `--delete-after` (preserving skipped files and pre-existing directories), zero-disk recursive `--spider`, `-i -F -B`, and recursive FTP with timestamping.
- **WARC/1.0 & Remaining Options**: ISO 28500 WARC/1.0 (multi-member GZIP or plain `.warc`, unbounded streaming capture of large redirect/error/chunked responses, `WARC-Truncated` on disconnect/timeout/partial, `--warc-max-size` rotation keeping request+response paired, `--warc-cdx` with whitespace escaping & redirect redaction, `--warc-dedup` revisit records excluding truncated/bodiless/`206`, deferred non-orphan requests, SHA-1 base32 digests, metadata & log archiving), HTTP & FTP `-N` timestamping, `--trust-server-names`, `--content-disposition`, `--content-on-error`, `--save-headers`, `--backups`, `--unlink`, `--method` (including RFC 9110 bodiless `--method=HEAD`, `204`, and `304`), `--body-data`/`--body-file`, `--start-pos` (streaming `200 OK` prefix skip & absolute-offset retry), `-o`/`-a`/`-d`/`-b`/`-S`/`--progress`/`--show-progress`/`--report-speed` (HTTP/HTTPS), `-w`/`--random-wait`/`-Q`/`--bind-address`/`--no-dns-cache`/`-4`/`-6`/`--prefer-family`, `.netrc`/`--ask-password`/`--use-askpass`, and unified Rustls advanced TLS (`--certificate`/`--private-key`, `--ca-directory`, `--crl-file`, `--pinnedpubkey`, `--secure-protocol`, `--ciphers`).

### Key Intentional Safety Differences & Compatibility Boundaries vs C Wget 1.20.3

- **`-O FILE` atomic commit**: `rwget` streams to an exclusive same-directory temp file after a `2xx` response and replaces the target only upon complete write, preserving existing files on `404` or interrupted transfers (C Wget truncates before connecting).
- **Safe `-c` resume & anti-splicing**: Interrupted `-c` transfers persist to `<target>.rwget.part` and redacted `<target>.rwget.state` so partial downloads never masquerade as complete files; the first Ctrl+C (or `SIGTERM`/`SIGHUP` on Linux) saves progress and exits with the platform's interrupted status, a second one exits immediately, and a checkpoint about every 5 seconds limits what a killed process loses; conflicting `206` `ETag`/`Last-Modified` validators or FTP `SIZE`/`MDTM` mismatches/over-delivery abort safely (`8`) before writing; `200 OK` restarts cleanly from byte 0; `416` commits only when length and a strong validator match; `-N -c` performs `HEAD` verification before resuming; oversized local files under FTP `-c` fail safely (`8`).
- **Safe `--delete-after` & `-A`/`-R` filtering**: `rwget` only deletes files created or replaced by the current run and never deletes skipped pre-existing files (HTTP `304`, `HEAD` match, `-nc`, FTP `-N`/`-m` skips, already-complete `-c` files, or pre-existing `robots.txt`) or pre-existing directories. Cleanup only prunes empty directories created by the current batch below the output root.
- **`--start-pos` & bodiless `HEAD`/`204`/`304`**: `--start-pos` stream-skips `200 OK` prefixes in O(1) memory, retries from `start_pos + bytes_written`, warns and disables `-c` when combined, and returns explicit exit `8` on initial `416` (instead of C Wget's `"already fully retrieved"` exit `0`). `--method=HEAD` and `204` honor RFC 9110 bodiless semantics with zero retries and no file creation (while allowing `--method=HEAD --warc-file`).
- **`-nc` with existing `-O FILE`**: Skips without network traffic and exits `0` uniformly (C Wget exits `1` for `-nc -O <existing>`).
- **Missing `-i FILE` and invalid `--ca-certificate`**: Fail explicitly (`3` for unreadable files, `5` for invalid/empty PEM) instead of succeeding silently or failing only mid-handshake.
- **Cookies & HSTS**: Follows RFC 6265 cookie matching (without C Wget's non-80/443 port suffix restriction) with built-in Mozilla PSL; persists HSTS file clears when `max-age=0` removes the last entry.
- **Modern TLS & Windows safety**: Rustls enforces TLS 1.2+ (explicitly rejecting deprecated `SSLv2`/`SSLv3`/`TLSv1`/`TLSv1_1` with exit `5`), `--random-file` uses the OS CSPRNG (`ring::rand::SystemRandom`), `--no-retr-symlinks` safely skips remote symlinks on Windows, `--preserve-permissions` reflects owner-write via NTFS read-only, and Windows illegal/control characters, traversal, and reserved device names (`CON`, `NUL`, `COM1`..`LPT9`) are always neutralized regardless of `--restrict-file-names` (`unix`/`windows`/`nocontrol`).
- With `-N -c`, HTTP and FTP over HTTP omit the automatic `If-Modified-Since` header when a successful `HEAD` indicates a download is needed. Direct FTP timestamp checks require both size and modification time to skip a file or reuse staged bytes.
- **Exact binary WARC framing**: `rwget` writes WARC temp files and volumes in binary mode with exact ISO 28500 `Content-Length`, unbounded streaming capture of redirects and error responses, `WARC-Truncated` on incomplete captures, escaped/redacted CDX rows, and non-orphan request/response pairing. A complete `206` segment can be followed by another request without a truncation marker. Short bodies under `--ignore-length` remain excluded from deduplication. WARC, CDX, and `-S` output strip credentials from redirect locations.
- **Compatibility-bounded flags**: `--local-encoding` / `--remote-encoding` validate names and pass UTF-8 through (emitting a non-quiet warning when non-UTF-8 is requested, without `iconv` transcoding); `--regex-type` accepts `posix`/`pcre` on the same linear-time Rust `regex` engine; `--progress`/`--show-progress`/`--report-speed` apply to HTTP/HTTPS summary output (`bar:force`/`bar:noscroll` accepted for compatibility).

See [docs/compatibility.md](compatibility.md) for the complete 151-option compatibility matrix, frozen C reference baselines, and detailed behavior notes.

---

## Safe Rollback

`rwget` is built and packaged strictly inside this repository (`dist\`) and does **not** overwrite your existing C `wget.exe`, alter user/system `PATH`, edit your `.wgetrc`/`wget.ini`, or touch Windows certificate stores.

- If you test `rwget` by placing `dist\wget.exe` or `dist\wget-socks5h.exe` in a separate folder (or invoking it by full path), your original C `wget.exe` remains completely untouched and immediately runnable from its original path.
- If you later choose to deploy `rwget` into a tools directory, keep a backup copy of your previous `wget.exe` (e.g., `wget-c-1.20.3.exe`) so rolling back is a single file restore.
