"""builds the standard WAFs the WCP runs measured against - OWASP CRS 4.29 on Coraza 3.8 at paranoia levels 1 to 4 and
libinjection on its own - into bin/coraza-standard, stages the CRS release into bin/crs and writes bin/standard.json

    python tools/standard/build.py [--check]

server/ is waf-ml-engine's tools/wcp/standard, copied byte for byte so a machine without that checkout builds the same
program - when the checkout is there the two must match. The CRS files come from waf-ml-engine's runs/wcp/crs when it
holds them, else from the release's own download, and either way must read the WCP runs' digest. One process serves
all five: PL N on port 9000 + N and libinjection on 9005, each on 127.0.0.1 and ::1. --check starts it once, sends
harmless probes and stops it
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
BIN = REPO / "bin"
WINDOWS = sys.platform == "win32"
BINARY = BIN / ("coraza-standard.exe" if WINDOWS else "coraza-standard")
SERVER = HERE / "server"
SOURCES = ("main.go", "go.mod", "go.sum")
BUILD_FLAGS = ["-mod=readonly", "-trimpath", "-buildvcs=false"]

CRS_VERSION = "4.29.0"
CRS_RELEASE = f"coreruleset-{CRS_VERSION}"
CONF = "coraza.conf-recommended"
# speed.py's crs_sha over the copy the WCP runs read - the conf, crs-setup.conf.example and every file in rules/
CRS_SHA256 = "5419c9a005f69731f700be5b0c1e6178c266ff28524f9dc99fd62a799f950305"
TARBALL = "crs-4.29.0.tar.gz"
DOWNLOADS = {
    TARBALL: ("https://github.com/coreruleset/coreruleset/archive/refs/tags/v4.29.0.tar.gz",
              "cedd55533de917b6e397352a67a31993da4c07816f1fefcc94eacf542fc86337"),
    CONF: ("https://raw.githubusercontent.com/corazawaf/coraza/v3.8.0/coraza.conf-recommended",
           "e980dbe457ef44ecf07dae2f70ccb2ed89448a988e066e4e1eed6fef8b974bfc"),
}
PORTS = {"crs-pl1": 9001, "crs-pl2": 9002, "crs-pl3": 9003, "crs-pl4": 9004, "libinjection": 9005}


def sibling(var: str, name: str) -> Path:
    return Path(os.environ[var]) if os.environ.get(var) else REPO.parent / name


def rel(path: Path) -> str:
    try:
        return path.resolve().relative_to(REPO).as_posix()
    except ValueError:
        return path.name


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 22), b""):
            h.update(chunk)
    return h.hexdigest()


def source_sha256(path: Path) -> str:
    # a Windows checkout may hold the go files with CRLF line ends - the program is the same
    return sha256(path.read_bytes().replace(b"\r\n", b"\n"))


def crs_files(crs: Path) -> tuple[Path, Path]:
    return crs / CRS_RELEASE, crs / CONF


def crs_sha(crs: Path) -> str | None:
    """speed.py's digest of a folder holding coreruleset-4.29.0/ and coraza.conf-recommended - None when incomplete"""
    rules, conf = crs_files(crs)
    if not (rules / "crs-setup.conf.example").is_file() or not (rules / "rules").is_dir() or not conf.is_file():
        return None
    h = hashlib.sha256()
    for path in [conf, rules / "crs-setup.conf.example", *sorted((rules / "rules").iterdir(), key=lambda p: p.name)]:
        if path.is_file():
            h.update(path.relative_to(crs).as_posix().encode() + b"\0" + path.read_bytes())
    return h.hexdigest()


def git(repo: Path, *args: str) -> str | None:
    env = {**os.environ, "GIT_OPTIONAL_LOCKS": "0"}
    try:
        out = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, env=env, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return out.stdout.strip() if out.returncode == 0 else None


def check_sources(engine: Path) -> dict:
    """server/ against waf-ml-engine's copy when that checkout is here - a drift stops the build"""
    ours = {name: source_sha256(SERVER / name) for name in SOURCES}
    facts = {"source": "tools/standard/server", "source_sha256": ours}
    theirs_dir = engine / "tools" / "wcp" / "standard"
    if not (theirs_dir / "main.go").is_file():
        facts["engine_copy"] = "not on this machine"
        return facts
    differ = [name for name in SOURCES if source_sha256(theirs_dir / name) != ours[name]]
    if differ:
        raise SystemExit(f"tools/standard/server differs from waf-ml-engine's tools/wcp/standard in {', '.join(differ)} - "
                         "copy the engine's files over server/ when that change is meant, then build again")
    facts["engine_copy"] = "identical"
    commit = git(engine, "log", "-1", "--format=%H", "--", "tools/wcp/standard")
    if commit:
        facts["engine_commit"] = commit
    return facts


def build(go: str) -> dict:
    if shutil.which(go) is None:
        raise SystemExit(f"Go is not at {go} - install Go 1.26.1 or later, or pass --go")
    BIN.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "CGO_ENABLED": "0"}
    # the build runs on a copy so nothing it writes lands beside the sources
    with tempfile.TemporaryDirectory(prefix="themis-standard-", ignore_cleanup_errors=True) as tmp:
        for name in SOURCES:
            shutil.copyfile(SERVER / name, Path(tmp) / name)
        started = time.perf_counter()
        done = subprocess.run([go, "build", *BUILD_FLAGS, "-o", str(BINARY), "."], cwd=tmp, env=env)
        if done.returncode != 0:
            hint = " - stop a running coraza-standard first" if WINDOWS else ""
            raise SystemExit(f"go build failed with exit code {done.returncode}{hint}")
        seconds = time.perf_counter() - started
    return {"build_seconds": round(seconds, 1), **version_m(go, BINARY)}


def version_m(go: str, binary: Path) -> dict:
    """the toolchain, modules and build settings Go stamped into the binary"""
    out = subprocess.run([go, "version", "-m", str(binary)], capture_output=True, text=True, timeout=60)
    facts: dict = {"modules": {}, "build": {}}
    for line in out.stdout.splitlines():
        parts = line.strip().split("\t")
        if line and not line[0].isspace():
            facts["go"] = line.rsplit(": ", 1)[-1].strip()
        elif parts[0] == "dep" and len(parts) >= 3:
            facts["modules"][parts[1]] = parts[2]
        elif parts[0] == "build" and len(parts) >= 2 and "=" in parts[1]:
            key, value = parts[1].split("=", 1)
            facts["build"][key] = value
    return facts


def download(url: str, expected: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as response:
        data = response.read()
    if sha256(data) != expected:
        raise SystemExit(f"{url} reads sha256 {sha256(data)[:16]}, expected {expected[:16]} - try again, and stop if it "
                         "still differs")
    return data


def stage_from_folder(source: Path, dest: Path) -> None:
    rules, conf = crs_files(source)
    (dest / CRS_RELEASE / "rules").mkdir(parents=True)
    shutil.copyfile(conf, dest / CONF)
    shutil.copyfile(rules / "crs-setup.conf.example", dest / CRS_RELEASE / "crs-setup.conf.example")
    for path in (rules / "rules").iterdir():
        if path.is_file():
            shutil.copyfile(path, dest / CRS_RELEASE / "rules" / path.name)


def stage_from_release(dest: Path) -> None:
    url, expected = DOWNLOADS[TARBALL]
    tarball = download(url, expected)
    url, expected = DOWNLOADS[CONF]
    (dest / CRS_RELEASE / "rules").mkdir(parents=True)
    (dest / CONF).write_bytes(download(url, expected))
    wanted = f"{CRS_RELEASE}/crs-setup.conf.example"
    with tarfile.open(fileobj=io.BytesIO(tarball), mode="r:gz") as tar:
        for member in tar.getmembers():
            parts = member.name.split("/")
            # only the setup file and the files right under rules/ - no other path is ever written
            keep = member.name == wanted or (len(parts) == 3 and parts[0] == CRS_RELEASE and parts[1] == "rules"
                                             and parts[2] not in ("", ".", ".."))
            if keep and member.isfile():
                (dest / Path(*parts)).write_bytes(tar.extractfile(member).read())


def stage_crs(engine: Path) -> dict:
    """bin/crs as the WCP runs read it, checked against their digest"""
    dest = BIN / "crs"
    if crs_sha(dest) == CRS_SHA256:
        try:
            return {"crs_source": json.loads((BIN / "standard.json").read_text(encoding="utf-8"))["crs_source"]}
        except (OSError, ValueError, KeyError):
            return {"crs_source": "bin/crs, staged before"}
    if dest.exists():
        shutil.rmtree(dest)
    source = engine / "runs" / "wcp" / "crs"
    if crs_sha(source) == CRS_SHA256:
        stage_from_folder(source, dest)
        origin = "waf-ml-engine runs/wcp/crs"
    else:
        stage_from_release(dest)
        origin = "the CRS 4.29.0 release and Coraza 3.8.0's conf, downloaded"
    digest = crs_sha(dest)
    if digest != CRS_SHA256:
        raise SystemExit(f"bin/crs reads {str(digest)[:16]}, the WCP runs' {CRS_SHA256[:16]} - delete bin/crs and build again")
    return {"crs_source": origin}


def command(crs: Path, port: int = 9001) -> list[str]:
    rules, conf = crs_files(crs)
    return [str(BINARY), "-crs", str(rules), "-coraza-conf", str(conf), "-port", str(port)]


def listening(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


def ask(port: int, method: str, target: str) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(method, target, body=b"" if method in ("POST", "PUT") else None,
                     headers={"User-Agent": "themis-probe/1", "Accept": "*/*"})
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def check(crs: Path) -> bool:
    """starts the server once on one core, probes PL1 and libinjection, stops it"""
    taken = [port for port in PORTS.values() if listening(port)]
    if taken:
        raise SystemExit(f"ports {taken} are taken - stop what holds them, then check again")
    env = {**os.environ, "GOMAXPROCS": "1"}
    with tempfile.TemporaryDirectory(prefix="themis-standard-check-", ignore_cleanup_errors=True) as tmp:
        log_path = Path(tmp) / "server.log"
        with open(log_path, "wb") as log:
            proc = subprocess.Popen(command(crs), cwd=REPO, env=env, stdin=subprocess.DEVNULL, stdout=log,
                                    stderr=subprocess.STDOUT)
        try:
            started = time.perf_counter()
            while not all(listening(port) for port in PORTS.values()):
                if proc.poll() is not None or time.perf_counter() - started > 60:
                    tail = log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-5:]
                    print("the server did not come up:", *tail, sep="\n  ")
                    return False
                time.sleep(0.2)
            print(f"up in {time.perf_counter() - started:.1f} s on ports {min(PORTS.values())}-{max(PORTS.values())}")
            probes = [("crs-pl1", "GET", "/probe-value-1", 200),
                      ("crs-pl1", "PUT", "/probe-value-1", 403),
                      ("libinjection", "GET", "/probe-value-1", 200)]
            ok = True
            for name, method, target, expected in probes:
                status, body = ask(PORTS[name], method, target)
                good = status == expected
                ok &= good
                print(f"{name} {method} {target}: {status} ({len(body)} bytes), {'as expected' if good else f'expected {expected}'}")
            return ok
        finally:
            proc.kill()
            proc.wait()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--go", default="go", help="the Go toolchain to build with")
    parser.add_argument("--engine", type=Path, default=sibling("THEMIS_WAF_ML_ENGINE", "waf-ml-engine"),
                        help="waf-ml-engine's checkout, read only - its source and CRS copy are compared, never changed")
    parser.add_argument("--check", action="store_true", help="then start it once, probe it and stop it")
    args = parser.parse_args()

    facts = check_sources(args.engine)
    facts.update(build(args.go))
    facts.update(stage_crs(args.engine))
    rules, conf = crs_files(BIN / "crs")
    modules = facts.get("modules", {})
    info = {
        "built_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "binary": rel(BINARY),
        "binary_sha256": file_sha256(BINARY),
        "go": facts.get("go"),
        "coraza": modules.get("github.com/corazawaf/coraza/v3"),
        "libinjection_go": modules.get("github.com/corazawaf/libinjection-go"),
        "crs": CRS_VERSION,
        "crs_dir": rel(rules),
        "coraza_conf": rel(conf),
        "crs_sha256": CRS_SHA256,
        "crs_tarball_sha256": DOWNLOADS[TARBALL][1],
        "coraza_conf_sha256": file_sha256(conf),
        "anomaly_threshold": "5, the release default - only the blocking paranoia level changes",
        "ports": PORTS,
        "build_flags": BUILD_FLAGS,
        **{k: v for k, v in facts.items() if k not in ("go",)},
    }
    (BIN / "standard.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    print(f"built {rel(BINARY)} with {info['go']}: Coraza {info['coraza']}, libinjection-go {info['libinjection_go']}, "
          f"CRS {CRS_VERSION} ({facts['crs_source']}), rules sha256 {CRS_SHA256[:16]}")
    print("wrote bin/standard.json")
    if args.check and not check(BIN / "crs"):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
