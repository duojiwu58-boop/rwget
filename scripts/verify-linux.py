"""Check a native Linux release executable with Python 3 and a loopback-only origin."""

import argparse
import os
import platform
import shutil
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

PAYLOAD = bytes(range(256)) * 1024


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/file":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(PAYLOAD)))
        self.end_headers()
        self.wfile.write(PAYLOAD)


def verify(binary, directory):
    arch = platform.machine()
    machine = {"x86_64": 62, "aarch64": 183}.get(arch)
    if platform.system() != "Linux" or machine is None:
        raise RuntimeError("Run this test on Linux x86_64 or ARM64")
    exe = directory / "wget"
    shutil.copy2(binary, exe)
    with exe.open("rb") as stream:
        header = stream.read(20)
    if header[:6] != b"\x7fELF\x02\x01" or int.from_bytes(header[18:20], "little") != machine:
        raise RuntimeError(f"Expected a native 64-bit ELF executable for {arch}")

    def run(*args, expected=0):
        result = subprocess.run(
            [exe, "--no-config", "--no-proxy", "--no-hsts", "-t", "1", *args],
            cwd=directory,
            env={"HOME": str(directory), "PATH": os.defpath},
            capture_output=True,
            timeout=15,
        )
        if result.returncode != expected:
            raise RuntimeError(f"{args} returned {result.returncode}: {result.stderr!r}")
        return result.stdout

    version = run("--version").decode()
    if not version.startswith("rwget ") or f"linux {arch}" not in version:
        raise RuntimeError(f"Unexpected version output: {version!r}")
    print(version.strip())
    with HTTPServer(("127.0.0.1", 0), Origin) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            output = directory / "测试 file.bin"
            run("-O", output.name, base + "/file")
            if output.read_bytes() != PAYLOAD or run("-qO-", base + "/file") != PAYLOAD:
                raise RuntimeError("Downloaded bytes differ")
            run("-O", output.name, base + "/missing", expected=8)
            if output.read_bytes() != PAYLOAD:
                raise RuntimeError("404 changed an existing file")
        finally:
            server.shutdown()
            thread.join()
    print(f"Verified Linux {arch} release, file and stdout transfers, and 404 handling")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, nargs="?", default=Path("target/release/wget"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="rwget-") as tmp:
        verify(args.binary, Path(tmp))
