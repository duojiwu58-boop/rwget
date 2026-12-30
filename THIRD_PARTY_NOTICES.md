# Third-Party Notices (`rwget`)

This file documents all third-party Rust crates locked in `Cargo.lock` for `rwget 0.1.0`, generated directly from `cargo metadata --locked --format-version 1` and partitioned against target `x86_64-pc-windows-gnu`.

- **Total locked third-party crates in `Cargo.lock`**: 202
- **Active `x86_64-pc-windows-gnu` runtime & build dependencies of `wget.exe`**: 165
- **Active `x86_64-pc-windows-gnu` dev-only test dependencies** (NOT compiled or linked into `dist\wget.exe` or `dist\wget-socks5h.exe`): 4
- **Other-target-only locked crates** (present in `Cargo.lock` for Cargo multi-target resolution, e.g., Unix, macOS, WASI, or non-x86_64 Windows `cfg` targets; NOT compiled on `x86_64-pc-windows-gnu`): 33

The tables below use Windows as the reference target. The Linux x86_64 and ARM64 GNU targets share the same normal and build dependency set, except for `cpufeatures 0.3.2`, which only x86_64 uses. Linux uses `openssl-probe` for certificate discovery in place of the Windows `schannel` backend, and `signal-hook` (with `signal-hook-registry` and `errno`) for termination signals. See section 6 for their licenses. Run `cargo tree --locked --target x86_64-unknown-linux-gnu -e normal,build` or substitute `aarch64-unknown-linux-gnu` to inspect the resolved graph.

## 1. Special Data, Cryptography & Platform Notices

- **Mozilla Public Suffix List (MPL-2.0)** via `psl 2.1.284`: The `psl` Rust crate source code is licensed under `MIT/Apache-2.0`, and it embeds compiled Public Suffix List data derived from the Mozilla Public Suffix List (<https://publicsuffix.org/>), which is subject to the **Mozilla Public License 2.0 (MPL-2.0)**.
- **`ring 0.17.14` (`Apache-2.0 AND ISC`)**: Cryptographic backend used by `rustls` and WARC SHA-1/CSPRNG on Windows and Linux. Portions originate from BoringSSL / OpenSSL and carry ISC and Apache-2.0 attribution requirements; see the upstream `LICENSE` in <https://github.com/briansmith/ring>.
- **Unicode / ICU4X Data (`Unicode-3.0`)**: UTS #46 IDNA / internationalization crates (`icu_*`, `idna_adapter`, `zerovec`, etc.) embed Unicode Character Database data licensed under **Unicode-3.0**.
- **Windows System DLLs**: The standalone release binary links dynamically only against standard OS-provided Windows system DLLs (verified offline by `scripts/verify.ps1`). No GNU Wget C source files, OpenSSL binaries, MinGW runtime DLLs, or Microsoft VC++ redistributables are bundled or redistributed.

## 2. Source and binary distribution

The [MIT license](LICENSE) covers the rwget project. Each dependency and data set retains its own license.

1. Include the project license and these notices when packaging rwget.
2. Include full copies of all applicable third-party license texts (including MIT, Apache-2.0, ISC, BSD-3-Clause, Unicode-3.0, Zlib, Unlicense, and MPL-2.0 for the embedded Mozilla Public Suffix List data) alongside any distributed release archive.
3. Keep release naming and `--version` branding distinct from official GNU Wget releases.

## 3. SPDX License Summary (`Cargo.lock`)

| SPDX License Expression | Windows x64 Runtime/Build | Windows x64 Dev-Only | Other-Target Locked | Total |
| --- | ---: | ---: | ---: | ---: |
| `MIT OR Apache-2.0` | 83 | 2 | 30 | 115 |
| `MIT` | 29 | 1 | 1 | 31 |
| `Unicode-3.0` | 18 | 0 | 0 | 18 |
| `Apache-2.0 OR MIT` | 11 | 1 | 0 | 12 |
| `MIT/Apache-2.0` | 7 | 0 | 0 | 7 |
| `Apache-2.0 OR ISC OR MIT` | 3 | 0 | 0 | 3 |
| `ISC` | 2 | 0 | 0 | 2 |
| `Unlicense OR MIT` | 2 | 0 | 0 | 2 |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | 1 | 0 | 0 | 1 |
| `0BSD OR MIT OR Apache-2.0` | 1 | 0 | 0 | 1 |
| `Apache-2.0` | 1 | 0 | 0 | 1 |
| `Apache-2.0 / MIT` | 1 | 0 | 0 | 1 |
| `Apache-2.0 AND ISC` | 1 | 0 | 0 | 1 |
| `Apache-2.0 OR BSL-1.0` | 1 | 0 | 0 | 1 |
| `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | 0 | 0 | 1 | 1 |
| `BSD-3-Clause` | 1 | 0 | 0 | 1 |
| `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | 0 | 0 | 1 | 1 |
| `MIT OR Apache-2.0 OR Zlib` | 1 | 0 | 0 | 1 |
| `MIT OR Zlib OR Apache-2.0` | 1 | 0 | 0 | 1 |
| `Zlib OR Apache-2.0 OR MIT` | 1 | 0 | 0 | 1 |

## 4. Runtime & Build Dependencies of `wget.exe` (`x86_64-pc-windows-gnu`, 165 crates)

These crates are resolved for normal or build-script/proc-macro edges of `rwget` on `x86_64-pc-windows-gnu` when building `dist\wget.exe` and `dist\wget-socks5h.exe`.

| Crate | Version | SPDX License | Repository | Authors |
| --- | --- | --- | --- | --- |
| `adler2` | `2.0.1` | `0BSD OR MIT OR Apache-2.0` | https://github.com/oyvindln/adler2 | Jonas Schievink, oyvindln |
| `aho-corasick` | `1.1.5` | `Unlicense OR MIT` | https://github.com/BurntSushi/aho-corasick | Andrew Gallant |
| `asn1-rs` | `0.7.2` | `MIT OR Apache-2.0` | https://github.com/rusticata/asn1-rs.git | Pierre Chifflier |
| `asn1-rs-derive` | `0.6.0` | `MIT OR Apache-2.0` | https://github.com/rusticata/asn1-rs.git | Pierre Chifflier |
| `asn1-rs-impl` | `0.2.0` | `MIT/Apache-2.0` | https://github.com/rusticata/asn1-rs.git | Pierre Chifflier |
| `atomic-waker` | `1.1.2` | `Apache-2.0 OR MIT` | https://github.com/smol-rs/atomic-waker | Stjepan Glavina, Contributors to futures-rs |
| `autocfg` | `1.5.2` | `Apache-2.0 OR MIT` | https://github.com/cuviper/autocfg | Josh Stone |
| `base64` | `0.22.1` | `MIT OR Apache-2.0` | https://github.com/marshallpierce/rust-base64 | Marshall Pierce |
| `base64` | `0.23.1` | `MIT OR Apache-2.0` | https://github.com/marshallpierce/rust-base64 | Marshall Pierce |
| `bitflags` | `2.13.2` | `MIT OR Apache-2.0` | https://github.com/bitflags/bitflags | The Rust Project Developers |
| `block-buffer` | `0.10.4` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/utils | RustCrypto Developers |
| `bytes` | `1.12.2` | `MIT` | https://github.com/tokio-rs/bytes | Carl Lerche, Sean McArthur |
| `cc` | `1.16.0` | `MIT OR Apache-2.0` | https://github.com/rust-lang/cc-rs | *(see repository)* |
| `cfg-if` | `1.0.5` | `MIT OR Apache-2.0` | https://github.com/rust-lang/cfg-if | Alex Crichton |
| `cfg_aliases` | `0.2.2` | `MIT` | https://github.com/katharostech/cfg_aliases | Zicklag |
| `chacha20` | `0.10.2` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/stream-ciphers | RustCrypto Developers |
| `cpufeatures` | `0.2.17` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/utils | RustCrypto Developers |
| `cpufeatures` | `0.3.2` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/utils | RustCrypto Developers |
| `crc32fast` | `1.5.6` | `MIT OR Apache-2.0` | https://github.com/srijs/rust-crc32fast | Sam Rijs, Alex Crichton |
| `crypto-common` | `0.1.7` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/traits | RustCrypto Developers |
| `data-encoding` | `2.11.1` | `MIT` | https://github.com/ia0/data-encoding | *(see repository)* |
| `der-parser` | `10.0.0` | `MIT OR Apache-2.0` | https://github.com/rusticata/der-parser.git | Pierre Chifflier |
| `deranged` | `0.5.9` | `MIT OR Apache-2.0` | https://github.com/jhpratt/deranged | Jacob Pratt |
| `digest` | `0.10.7` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/traits | RustCrypto Developers |
| `displaydoc` | `0.2.7` | `MIT OR Apache-2.0` | https://github.com/yaahc/displaydoc | Jane Lusby |
| `equivalent` | `1.0.2` | `Apache-2.0 OR MIT` | https://github.com/indexmap-rs/equivalent | *(see repository)* |
| `fastrand` | `2.5.0` | `Apache-2.0 OR MIT` | https://github.com/smol-rs/fastrand | Stjepan Glavina |
| `find-msvc-tools` | `0.1.18` | `MIT OR Apache-2.0` | https://github.com/rust-lang/cc-rs | *(see repository)* |
| `flate2` | `1.2.0` | `MIT OR Apache-2.0` | https://github.com/rust-lang/flate2-rs | Alex Crichton, Josh Triplett |
| `fnv` | `1.0.7` | `Apache-2.0 / MIT` | https://github.com/servo/rust-fnv | Alex Crichton |
| `form_urlencoded` | `1.2.3` | `MIT OR Apache-2.0` | https://github.com/servo/rust-url | The rust-url developers |
| `futures-channel` | `0.3.34` | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs | *(see repository)* |
| `futures-core` | `0.3.34` | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs | *(see repository)* |
| `futures-io` | `0.3.34` | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs | *(see repository)* |
| `futures-macro` | `0.3.34` | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs | *(see repository)* |
| `futures-sink` | `0.3.34` | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs | *(see repository)* |
| `futures-task` | `0.3.34` | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs | *(see repository)* |
| `futures-util` | `0.3.34` | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs | *(see repository)* |
| `generic-array` | `0.14.7` | `MIT` | https://github.com/fizyk20/generic-array.git | Bartłomiej Kamiński, Aaron Trent |
| `getrandom` | `0.2.17` | `MIT OR Apache-2.0` | https://github.com/rust-random/getrandom | The Rand Project Developers |
| `getrandom` | `0.4.4` | `MIT OR Apache-2.0` | https://github.com/rust-random/getrandom | The Rand Project Developers |
| `h2` | `0.4.19` | `MIT` | https://github.com/hyperium/h2 | Carl Lerche, Sean McArthur |
| `h3` | `0.0.9` | `MIT` | https://github.com/hyperium/h3 | Sean McArthur, Jean-Christophe BEGUE |
| `h3-quinn` | `0.0.12` | `MIT` | https://github.com/hyperium/h3 | Jean-Christophe BEGUE |
| `hashbrown` | `0.17.2` | `MIT OR Apache-2.0` | https://github.com/rust-lang/hashbrown | *(see repository)* |
| `http` | `1.6.0` | `MIT OR Apache-2.0` | https://github.com/hyperium/http | Alex Crichton, Carl Lerche, Sean McArthur |
| `http-body` | `1.1.0` | `MIT` | https://github.com/hyperium/http-body | Carl Lerche, Lucio Franco, Sean McArthur |
| `http-body-util` | `0.1.5` | `MIT` | https://github.com/hyperium/http-body | Carl Lerche, Lucio Franco, Sean McArthur |
| `httparse` | `1.10.1` | `MIT OR Apache-2.0` | https://github.com/seanmonstar/httparse | Sean McArthur |
| `httpdate` | `1.0.4` | `MIT OR Apache-2.0` | https://github.com/pyfisch/httpdate | Pyfisch |
| `hyper` | `1.13.1` | `MIT` | https://github.com/hyperium/hyper | Sean McArthur |
| `hyper-rustls` | `0.27.11` | `Apache-2.0 OR ISC OR MIT` | https://github.com/rustls/hyper-rustls | *(see repository)* |
| `hyper-util` | `0.1.22` | `MIT` | https://github.com/hyperium/hyper-util | Sean McArthur |
| `icu_collections` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x | The ICU4X Project Developers |
| `icu_locale_core` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x | The ICU4X Project Developers |
| `icu_normalizer` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x | The ICU4X Project Developers |
| `icu_normalizer_data` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x | The ICU4X Project Developers |
| `icu_properties` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x | The ICU4X Project Developers |
| `icu_properties_data` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x | The ICU4X Project Developers |
| `icu_provider` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x | The ICU4X Project Developers |
| `idna` | `1.1.0` | `MIT OR Apache-2.0` | https://github.com/servo/rust-url/ | The rust-url developers |
| `idna_adapter` | `1.2.2` | `Apache-2.0 OR MIT` | https://github.com/hsivonen/idna_adapter | The rust-url developers |
| `indexmap` | `2.14.2` | `Apache-2.0 OR MIT` | https://github.com/indexmap-rs/indexmap | *(see repository)* |
| `ipnet` | `2.12.3` | `MIT OR Apache-2.0` | https://github.com/krisprice/ipnet | Kris Price |
| `itoa` | `1.0.19` | `MIT OR Apache-2.0` | https://github.com/dtolnay/itoa | David Tolnay |
| `lazy_static` | `1.5.1` | `MIT OR Apache-2.0` | https://github.com/rust-lang-nursery/lazy-static.rs | Marvin Löbel |
| `libc` | `0.2.192` | `MIT OR Apache-2.0` | https://github.com/rust-lang/libc | *(see repository)* |
| `litemap` | `0.8.3` | `Unicode-3.0` | https://github.com/unicode-org/icu4x | The ICU4X Project Developers |
| `log` | `0.4.35` | `MIT OR Apache-2.0` | https://github.com/rust-lang/log | The Rust Project Developers |
| `lru-slab` | `0.1.3` | `MIT OR Apache-2.0 OR Zlib` | https://github.com/Ralith/lru-slab | Benjamin Saunders |
| `md-5` | `0.10.6` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/hashes | RustCrypto Developers |
| `memchr` | `2.8.4` | `Unlicense OR MIT` | https://github.com/BurntSushi/memchr | Andrew Gallant, bluss |
| `minimal-lexical` | `0.2.1` | `MIT/Apache-2.0` | https://github.com/Alexhuszagh/minimal-lexical | Alex Huszagh |
| `miniz_oxide` | `0.9.1` | `MIT OR Zlib OR Apache-2.0` | https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide | Frommi, oyvindln, Rich Geldreich richgel99@gmail.com |
| `mio` | `1.2.6` | `MIT` | https://github.com/tokio-rs/mio | Carl Lerche, Thomas de Zeeuw, Tokio Contributors |
| `nom` | `7.1.3` | `MIT` | https://github.com/Geal/nom | contact@geoffroycouprie.com |
| `num-bigint` | `0.4.8` | `MIT OR Apache-2.0` | https://github.com/rust-num/num-bigint | The Rust Project Developers |
| `num-conv` | `0.2.2` | `MIT OR Apache-2.0` | https://github.com/jhpratt/num-conv | Jacob Pratt |
| `num-integer` | `0.1.47` | `MIT OR Apache-2.0` | https://github.com/rust-num/num-integer | The Rust Project Developers |
| `num-traits` | `0.2.19` | `MIT OR Apache-2.0` | https://github.com/rust-num/num-traits | The Rust Project Developers |
| `oid-registry` | `0.8.1` | `MIT OR Apache-2.0` | https://github.com/rusticata/oid-registry.git | Pierre Chifflier |
| `once_cell` | `1.21.4` | `MIT OR Apache-2.0` | https://github.com/matklad/once_cell | Aleksey Kladov |
| `percent-encoding` | `2.3.2` | `MIT OR Apache-2.0` | https://github.com/servo/rust-url/ | The rust-url developers |
| `pin-project-lite` | `0.2.19` | `Apache-2.0 OR MIT` | https://github.com/taiki-e/pin-project-lite | *(see repository)* |
| `potential_utf` | `0.1.6` | `Unicode-3.0` | https://github.com/unicode-org/icu4x | The ICU4X Project Developers |
| `powerfmt` | `0.2.1` | `MIT OR Apache-2.0` | https://github.com/jhpratt/powerfmt | Jacob Pratt |
| `proc-macro2` | `1.0.113` | `MIT OR Apache-2.0` | https://github.com/dtolnay/proc-macro2 | David Tolnay, Alex Crichton |
| `psl` | `2.1.284` | `MIT/Apache-2.0` | https://github.com/addr-rs/psl | rushmorem |
| `psl-types` | `2.0.11` | `MIT/Apache-2.0` | https://github.com/addr-rs/psl-types | rushmorem |
| `quinn` | `0.11.12` | `MIT OR Apache-2.0` | https://github.com/quinn-rs/quinn | *(see repository)* |
| `quinn-proto` | `0.11.19` | `MIT OR Apache-2.0` | https://github.com/quinn-rs/quinn | *(see repository)* |
| `quinn-udp` | `0.5.16` | `MIT OR Apache-2.0` | https://github.com/quinn-rs/quinn | *(see repository)* |
| `quote` | `1.0.47` | `MIT OR Apache-2.0` | https://github.com/dtolnay/quote | David Tolnay |
| `rand` | `0.10.5` | `MIT OR Apache-2.0` | https://github.com/rust-random/rand | The Rand Project Developers, The Rust Project Developers |
| `rand_core` | `0.10.1` | `MIT OR Apache-2.0` | https://github.com/rust-random/rand_core | The Rand Project Developers |
| `rand_pcg` | `0.10.3` | `MIT OR Apache-2.0` | https://github.com/rust-random/rngs | The Rand Project Developers |
| `regex` | `1.13.2` | `MIT OR Apache-2.0` | https://github.com/rust-lang/regex | The Rust Project Developers, Andrew Gallant |
| `regex-automata` | `0.4.19` | `MIT OR Apache-2.0` | https://github.com/rust-lang/regex | The Rust Project Developers, Andrew Gallant |
| `regex-syntax` | `0.8.12` | `MIT OR Apache-2.0` | https://github.com/rust-lang/regex | The Rust Project Developers, Andrew Gallant |
| `reqwest` | `0.12.28` | `MIT OR Apache-2.0` | https://github.com/seanmonstar/reqwest | Sean McArthur |
| `ring` | `0.17.14` | `Apache-2.0 AND ISC` | https://github.com/briansmith/ring | *(see repository)* |
| `rustc-hash` | `2.1.5` | `Apache-2.0 OR MIT` | https://github.com/rust-lang/rustc-hash | The Rust Project Developers |
| `rusticata-macros` | `4.1.0` | `MIT/Apache-2.0` | https://github.com/rusticata/rusticata-macros.git | Pierre Chifflier |
| `rustls` | `0.23.49` | `Apache-2.0 OR ISC OR MIT` | https://github.com/rustls/rustls | *(see repository)* |
| `rustls-native-certs` | `0.8.5` | `Apache-2.0 OR ISC OR MIT` | https://github.com/rustls/rustls-native-certs | *(see repository)* |
| `rustls-pki-types` | `1.16.0` | `MIT OR Apache-2.0` | https://github.com/rustls/pki-types | *(see repository)* |
| `rustls-webpki` | `0.103.17` | `ISC` | https://github.com/rustls/webpki | *(see repository)* |
| `ryu` | `1.0.23` | `Apache-2.0 OR BSL-1.0` | https://github.com/dtolnay/ryu | David Tolnay |
| `schannel` | `0.1.31` | `MIT` | https://github.com/steffengy/schannel-rs | Steven Fackler, Steffen Butzer |
| `serde` | `1.0.230` | `MIT OR Apache-2.0` | https://github.com/serde-rs/serde | Erick Tryzelaar, David Tolnay |
| `serde_core` | `1.0.230` | `MIT OR Apache-2.0` | https://github.com/serde-rs/serde | Erick Tryzelaar, David Tolnay |
| `serde_derive` | `1.0.230` | `MIT OR Apache-2.0` | https://github.com/serde-rs/serde | Erick Tryzelaar, David Tolnay |
| `serde_urlencoded` | `0.7.1` | `MIT/Apache-2.0` | https://github.com/nox/serde_urlencoded | Anthony Ramine |
| `sha2` | `0.10.9` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/hashes | RustCrypto Developers |
| `shlex` | `2.0.1` | `MIT OR Apache-2.0` | https://github.com/comex/rust-shlex | comex, Fenhl, Adrian Taylor, Alex Touchet, Daniel Parks, Garrett Berg |
| `simd-adler32` | `0.3.10` | `MIT` | https://github.com/mcountryman/simd-adler32 | Marvin Countryman |
| `slab` | `0.4.12` | `MIT` | https://github.com/tokio-rs/slab | Carl Lerche |
| `smallvec` | `1.16.7` | `MIT OR Apache-2.0` | https://github.com/smallvec/smallvec | The Servo Project Developers |
| `socket2` | `0.6.7` | `MIT OR Apache-2.0` | https://github.com/rust-lang/socket2 | Alex Crichton, Thomas de Zeeuw |
| `stable_deref_trait` | `1.2.1` | `MIT OR Apache-2.0` | https://github.com/storyyeller/stable_deref_trait | Robert Grosse |
| `subtle` | `2.6.1` | `BSD-3-Clause` | https://github.com/dalek-cryptography/subtle | Isis Lovecruft, Henry de Valence |
| `syn` | `2.0.119` | `MIT OR Apache-2.0` | https://github.com/dtolnay/syn | David Tolnay |
| `syn` | `3.0.11` | `MIT OR Apache-2.0` | https://github.com/dtolnay/syn | David Tolnay |
| `sync_wrapper` | `1.0.3` | `Apache-2.0` | https://github.com/Actyx/sync_wrapper | Actyx AG |
| `synstructure` | `0.13.2` | `MIT` | https://github.com/mystor/synstructure | Nika Layzell |
| `synstructure` | `0.14.0` | `MIT` | https://github.com/mystor/synstructure | Nika Layzell |
| `thiserror` | `2.0.24` | `MIT OR Apache-2.0` | https://github.com/dtolnay/thiserror | David Tolnay |
| `thiserror-impl` | `2.0.24` | `MIT OR Apache-2.0` | https://github.com/dtolnay/thiserror | David Tolnay |
| `time` | `0.3.55` | `MIT OR Apache-2.0` | https://github.com/time-rs/time | Jacob Pratt, Time contributors |
| `time-core` | `0.1.9` | `MIT OR Apache-2.0` | https://github.com/time-rs/time | Jacob Pratt, Time contributors |
| `time-macros` | `0.2.32` | `MIT OR Apache-2.0` | https://github.com/time-rs/time | Jacob Pratt, Time contributors |
| `tinystr` | `0.8.5` | `Unicode-3.0` | https://github.com/unicode-org/icu4x | The ICU4X Project Developers |
| `tinyvec` | `1.13.3` | `Zlib OR Apache-2.0 OR MIT` | https://github.com/Lokathor/tinyvec | Lokathor |
| `tokio` | `1.55.1` | `MIT` | https://github.com/tokio-rs/tokio | Tokio Contributors |
| `tokio-macros` | `2.7.2` | `MIT` | https://github.com/tokio-rs/tokio | Tokio Contributors |
| `tokio-rustls` | `0.26.6` | `MIT OR Apache-2.0` | https://github.com/rustls/tokio-rustls | *(see repository)* |
| `tokio-util` | `0.7.20` | `MIT` | https://github.com/tokio-rs/tokio | Tokio Contributors |
| `tower` | `0.5.3` | `MIT` | https://github.com/tower-rs/tower | Tower Maintainers |
| `tower-http` | `0.6.11` | `MIT` | https://github.com/tower-rs/tower-http | Tower Maintainers |
| `tower-layer` | `0.3.3` | `MIT` | https://github.com/tower-rs/tower | Tower Maintainers |
| `tower-service` | `0.3.3` | `MIT` | https://github.com/tower-rs/tower | Tower Maintainers |
| `tracing` | `0.1.45` | `MIT` | https://github.com/tokio-rs/tracing | Eliza Weisman, Tokio Contributors |
| `tracing-core` | `0.1.37` | `MIT` | https://github.com/tokio-rs/tracing | Tokio Contributors |
| `try-lock` | `0.2.5` | `MIT` | https://github.com/seanmonstar/try-lock | Sean McArthur |
| `typenum` | `1.20.1` | `MIT OR Apache-2.0` | https://github.com/paholg/typenum | *(see repository)* |
| `unicode-ident` | `1.0.27` | `(MIT OR Apache-2.0) AND Unicode-3.0` | https://github.com/dtolnay/unicode-ident | David Tolnay |
| `untrusted` | `0.9.0` | `ISC` | https://github.com/briansmith/untrusted | Brian Smith |
| `url` | `2.5.9` | `MIT OR Apache-2.0` | https://github.com/servo/rust-url | The rust-url developers |
| `utf8_iter` | `1.1.0` | `Apache-2.0 OR MIT` | https://github.com/hsivonen/utf8_iter | Henri Sivonen |
| `utf_types` | `1.0.0` | `Apache-2.0 OR MIT` | https://github.com/hsivonen/utf_types | Henri Sivonen |
| `version_check` | `0.9.5` | `MIT/Apache-2.0` | https://github.com/SergioBenitez/version_check | Sergio Benitez |
| `want` | `0.3.2` | `MIT` | https://github.com/seanmonstar/want | Sean McArthur |
| `windows-link` | `0.101.0` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs | *(see repository)* |
| `windows-link` | `0.2.1` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs | *(see repository)* |
| `windows-sys` | `0.61.2` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs | *(see repository)* |
| `writeable` | `0.6.4` | `Unicode-3.0` | https://github.com/unicode-org/icu4x | The ICU4X Project Developers |
| `x509-parser` | `0.18.1` | `MIT OR Apache-2.0` | https://github.com/rusticata/x509-parser.git | Pierre Chifflier |
| `yoke` | `0.8.4` | `Unicode-3.0` | https://github.com/unicode-org/icu4x | Manish Goregaokar |
| `yoke-derive` | `0.8.4` | `Unicode-3.0` | https://github.com/unicode-org/icu4x | Manish Goregaokar |
| `zerofrom` | `0.1.8` | `Unicode-3.0` | https://github.com/unicode-org/icu4x | The ICU4X Project Developers |
| `zerofrom-derive` | `0.1.8` | `Unicode-3.0` | https://github.com/unicode-org/icu4x | Manish Goregaokar |
| `zeroize` | `1.9.2` | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/utils | The RustCrypto Project Developers |
| `zerotrie` | `0.2.5` | `Unicode-3.0` | https://github.com/unicode-org/icu4x | The ICU4X Project Developers |
| `zerovec` | `0.11.9` | `Unicode-3.0` | https://github.com/unicode-org/icu4x | The ICU4X Project Developers |
| `zerovec-derive` | `0.11.7` | `Unicode-3.0` | https://github.com/unicode-org/icu4x | Manish Goregaokar |

## 5. Dev-Only Test Dependencies (`x86_64-pc-windows-gnu`, 4 crates)

These crates are used strictly in automated tests (e.g., `rcgen` ephemeral test CAs) and are **not** compiled or linked into `dist\wget.exe` or `dist\wget-socks5h.exe`.

| Crate | Version | SPDX License | Repository | Authors |
| --- | --- | --- | --- | --- |
| `bit-vec` | `0.9.1` | `Apache-2.0 OR MIT` | https://github.com/contain-rs/bit-vec | Alexis Beingessner |
| `pem` | `4.0.1` | `MIT` | https://github.com/jcreekmore/pem-rs.git | Jonathan Creekmore |
| `rcgen` | `0.14.12` | `MIT OR Apache-2.0` | https://github.com/rustls/rcgen | *(see repository)* |
| `yasna` | `0.6.0` | `MIT OR Apache-2.0` | https://github.com/qnighy/yasna.rs | Masaki Hara |

## 6. Other-Target-Only Locked Crates in `Cargo.lock` (33 crates)

These crates appear in `Cargo.lock` for Cargo cross-platform dependency resolution (e.g., Unix, macOS, WASI, or non-x86_64 Windows `cfg` targets such as `aarch64`) and are **not** compiled on `x86_64-pc-windows-gnu`.

| Crate | Version | Lockfile Scope | SPDX License | Repository | Authors |
| --- | --- | --- | --- | --- | --- |
| `bumpalo` | `3.20.4` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/fitzgen/bumpalo | Nick Fitzgerald |
| `core-foundation` | `0.10.1` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/servo/core-foundation-rs | The Servo Project Developers |
| `core-foundation-sys` | `0.8.7` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/servo/core-foundation-rs | The Servo Project Developers |
| `errno` | `0.3.15` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/lambda-fairy/rust-errno | Chris Wong, Dan Gohman |
| `js-sys` | `0.3.108` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/js-sys | The wasm-bindgen Developers |
| `openssl-probe` | `0.2.2` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/rustls/openssl-probe | Alex Crichton |
| `r-efi` | `7.2.0` | other-target runtime/build | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | https://github.com/r-efi/r-efi | *(see repository)* |
| `rustversion` | `1.0.23` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/dtolnay/rustversion | David Tolnay |
| `security-framework` | `3.7.0` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/kornelski/rust-security-framework | Steven Fackler, Kornel |
| `security-framework-sys` | `2.17.0` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/kornelski/rust-security-framework | Steven Fackler, Kornel |
| `serde_json` | `1.0.157` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/serde-rs/json | *(see repository)* |
| `signal-hook` | `0.4.7` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/vorner/signal-hook | Michal 'vorner' Vaner, Thomas Himmelstoss |
| `signal-hook-registry` | `1.4.9` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/vorner/signal-hook | Michal 'vorner' Vaner, Masaki Hara |
| `wasi` | `0.11.1+wasi-snapshot-preview1` | other-target runtime/build | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | https://github.com/bytecodealliance/wasi | The Cranelift Project Developers |
| `wasm-bindgen` | `0.2.131` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen | The wasm-bindgen Developers |
| `wasm-bindgen-futures` | `0.4.81` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/futures | The wasm-bindgen Developers |
| `wasm-bindgen-macro` | `0.2.131` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/macro | The wasm-bindgen Developers |
| `wasm-bindgen-macro-support` | `0.2.131` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen/tree/main/crates/macro-support | The wasm-bindgen Developers |
| `wasm-bindgen-shared` | `0.2.131` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/shared | The wasm-bindgen Developers |
| `wasm-streams` | `0.4.2` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/MattiasBuelens/wasm-streams/ | Mattias Buelens |
| `web-sys` | `0.3.108` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/web-sys | The wasm-bindgen Developers |
| `web-time` | `1.1.0` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/daxpedda/web-time | *(see repository)* |
| `windows_aarch64_gnullvm` | `0.52.6` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs | Microsoft |
| `windows_aarch64_msvc` | `0.52.6` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs | Microsoft |
| `windows_i686_gnu` | `0.52.6` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs | Microsoft |
| `windows_i686_gnullvm` | `0.52.6` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs | Microsoft |
| `windows_i686_msvc` | `0.52.6` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs | Microsoft |
| `windows_x86_64_gnu` | `0.52.6` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs | Microsoft |
| `windows_x86_64_gnullvm` | `0.52.6` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs | Microsoft |
| `windows_x86_64_msvc` | `0.52.6` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs | Microsoft |
| `windows-sys` | `0.52.0` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs | Microsoft |
| `windows-targets` | `0.52.6` | other-target runtime/build | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs | Microsoft |
| `zmij` | `1.0.23` | other-target runtime/build | `MIT` | https://github.com/dtolnay/zmij | David Tolnay |
