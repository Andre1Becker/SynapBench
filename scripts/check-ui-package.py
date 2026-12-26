#!/usr/bin/env python3
"""Check the web UI archive against a real `impkeeper serve` (ADR 0174).

Prerequisite (repository root): `(cd ui && npm ci)` and
`cargo build --locked -p impkeeper-cli --bins`.

Builds the archive twice (equal bytes), unpacks it, verifies `SHA256SUMS`,
starts the service on loopback with the unpacked `web/` directory and compares
every served file with the unpacked one. No provider call is made; all secrets
are random, per run and in a temporary directory.
"""

import hashlib
import json
import secrets
import subprocess
import sys
import tarfile
import tempfile
import threading
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
BINARY = REPO / "target" / "debug" / "impkeeper"
LICENCE_TEXTS = (
    "geist-OFL-1.1.txt",
    "geist-mono-OFL-1.1.txt",
    "phosphor-icons-MIT.txt",
    "react-MIT.txt",
    "rolldown-MIT.txt",
    "vite-MIT.txt",
)


def check(condition: bool, label: str) -> None:
    if not condition:
        raise SystemExit(f"FAIL {label}")
    print(f"ok {label}")


def package(out: Path, *flags: str) -> Path:
    command = [sys.executable, str(REPO / "scripts" / "package-ui.py")]
    command += ["--out", str(out), *flags]
    result = subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True)
    return Path(result.stdout.strip())


def main() -> None:
    check(BINARY.is_file(), "service binary is built")
    with tempfile.TemporaryDirectory(prefix="impkeeper-ui-package-") as temporary:
        run = Path(temporary)
        first = package(run / "first")
        second = package(run / "second")
        check(first.read_bytes() == second.read_bytes(), "two builds, equal archives")
        digest = hashlib.sha256(first.read_bytes()).hexdigest()
        sidecar = Path(f"{first}.sha256").read_text(encoding="ascii")
        check(sidecar == f"{digest}  {first.name}\n", "archive checksum file")

        with tarfile.open(first) as tar:
            tar.extractall(run / "unpacked", filter="data")
        root = run / "unpacked" / first.name.removesuffix(".tar.gz")
        listed = {}
        for line in (root / "SHA256SUMS").read_text(encoding="ascii").splitlines():
            expected, name = line.split("  ", 1)
            listed[name] = expected
        present = {
            path.relative_to(root).as_posix()
            for path in root.rglob("*")
            if path.is_file() and path != root / "SHA256SUMS"
        }
        check(present == set(listed), "SHA256SUMS lists exactly the unpacked files")
        check(
            all(
                hashlib.sha256((root / name).read_bytes()).hexdigest() == expected
                for name, expected in listed.items()
            ),
            "unpacked files match SHA256SUMS",
        )
        check(
            {"LICENSE", "THIRD_PARTY_NOTICES.md"}
            | {f"licenses/{name}" for name in LICENCE_TEXTS}
            <= present,
            "licence texts are included",
        )
        serve(run, root / "web")


def serve(run: Path, web: Path) -> None:
    (run / "project-a").mkdir()
    for name, value in (("enroll", 32),):
        file = run / name
        file.write_text(secrets.token_hex(value), encoding="ascii")
        file.chmod(0o600)
    command = [
        str(BINARY), "serve",
        "--db", str(run / "service.sqlite"),
        "--project", "project-a",
        "--project-root", str(run / "project-a"),
        "--report", "reports/test-report.json",
        "--base-url", "http://127.0.0.1:1",
        "--model", "fixture-model", "--model-version", "1",
        "--api-addr", "127.0.0.1:0",
        "--api-allowed-origin", "http://localhost:1",
        "--api-audit-db", str(run / "audit.db"),
        "--api-enrollment-token-file", str(run / "enroll"),
        "--api-ui-dir", str(web),
    ]  # fmt: skip
    service = subprocess.Popen(command, stdout=subprocess.PIPE, text=True)
    # A service that neither gets ready nor exits must not hang the check.
    deadline = threading.Timer(60, service.kill)
    deadline.start()
    try:
        ready = json.loads(service.stdout.readline() or "{}")
        deadline.cancel()
        check(ready.get("kind") == "product_api_ready", "service accepts the bundle")
        base = f"http://{ready['address']}"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        files = sorted(path for path in web.rglob("*") if path.is_file())
        for path in files:
            url = f"{base}/{path.relative_to(web).as_posix()}"
            with opener.open(url, timeout=30) as response:
                if response.read() != path.read_bytes():
                    check(False, f"served bytes differ: {url}")
        check(bool(files), f"all {len(files)} bundle files served unchanged")
        with opener.open(f"{base}/", timeout=30) as response:
            index = (web / "index.html").read_bytes()
            check(response.read() == index, "/ serves the packaged index.html")
    finally:
        deadline.cancel()
        service.kill()
        service.wait()


if __name__ == "__main__":
    main()
