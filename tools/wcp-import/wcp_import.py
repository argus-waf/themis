"""The WCP's diagnosis half, built as the WCP's own client sends it, for Themis's wcp-diag set.

    python -I wcp_import.py env
    python -I wcp_import.py fetch --to DIR
    python -I wcp_import.py build --datasets DIR --out ROWS --report JSON

Run it under the WCP's pinned client (requirements.txt) on Python 3.12; `themis wcp import` makes that venv and runs
these steps. `build` prepares every diagnosis-half request the way open-appsec's waf-comparison-project (commit 8ec8263)
sends it through helper.send_request - requests 2.32.5 over urllib3 2.8.0 with brotli installed - and writes the rows
in the stream Themis reads (ROWS_MAGIC, below). It is a frozen copy of waf-ml-engine's wcp_build.prepared with three
changes that make it the wire rather than the WAF's reading of it: header values keep their spaces, the target goes
through urllib3's own _encode_target and requests' collapse of a leading double slash, and Host, Content-Length and
Transfer-Encoding are left for Themis to frame.

A row the WCP gets no answer for is left out and counted by reason: a header the client refuses, or a declared
Content-Length above the body, which leaves the server waiting. The held-out half is never written - its browsing files
are never opened, and an attack row whose payload key is held out is skipped before it is prepared.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import struct
import sys
import zipfile
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HERE = Path(__file__).resolve().parent
SPLIT = HERE / "split.json"
CATEGORIES = HERE / "categories.json"
FILES = HERE / "files.sha256"
REQUIREMENTS = HERE / "requirements.txt"

SPLIT_SHA256 = "af18a09d3c9952dd23f7321c9076518bbb7be265dd762d5ab600b0e5fded2874"
CATEGORIES_SHA256 = "4b24f31a097db458c7ac51c5eb9c1354b75b96a6276034823cf2dd360a754666"

WCP_COMMIT = "8ec8263"
LEGITIMATE_URL = "https://downloads.openappsec.io/waf-comparison-project/legitimate.zip"
MALICIOUS_URL = "https://downloads.openappsec.io/waf-comparison-project/malicious.zip"
MALICIOUS_ZIP_SHA256 = "131314e5c13b07ec686e6b16b8010008063d977b5ff8eb552819c138c00b7b2b"
FREE_BYTES = 10 * 1024**3

ROWS_MAGIC = b"themis-wcp-rows-1\n"
ROW_END = 0xFF
NULL = 0xFFFFFFFF
GROUPS = ("test_name", "test_id", "kind", "site", "session", "category", "attack_class", "payload_key", "method")

UNSENDABLE_HEADER = "a header the client refuses - not latin-1, or a name or value requests or http.client rejects"
STALE_LENGTH = "a declared Content-Length above the body - the server waits for bytes that never come"
BAD_LENGTH = "a declared Content-Length that is not a number"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def pins() -> dict[str, str]:
    out = {}
    for line in REQUIREMENTS.read_text(encoding="utf-8").splitlines():
        line = line.split("#")[0].strip()
        if line:
            name, version = line.split("==")
            out[name.strip().lower()] = version.strip()
    return out


def environment() -> dict:
    """the interpreter and the client as installed - and whether anything would change the requests' headers"""
    from importlib.metadata import PackageNotFoundError, version

    found = {}
    for name in pins():
        try:
            found[name] = version(name)
        except PackageNotFoundError:
            found[name] = None
    try:
        import zstandard  # noqa: F401

        zstd = True
    except ImportError:
        zstd = False
    import requests

    accept = requests.utils.default_headers()["Accept-Encoding"]
    problems = [f"{n} is {found[n]}, pinned {v}" for n, v in pins().items() if found[n] != v]
    if sys.version_info[:2] != (3, 12):
        problems.append(f"python is {sys.version_info[0]}.{sys.version_info[1]}, not 3.12")
    if zstd:
        problems.append("zstandard is importable, which adds zstd to Accept-Encoding")
    if accept != "gzip, deflate, br":
        problems.append(f"the client's Accept-Encoding is {accept!r}, not 'gzip, deflate, br'")
    return {
        "python": ".".join(map(str, sys.version_info[:3])),
        "packages": found,
        "zstandard": zstd,
        "accept_encoding": accept,
        "problems": problems,
    }


def check_pinned(path: Path, want: str) -> None:
    got = sha256(path)
    if got != want:
        raise SystemExit(f"{path.name} hashes to {got}, pinned {want} - the importer's frozen inputs changed")


class Split:
    """the frozen split's diagnosis half and its payload keys - waf-ml-engine analysis.honesty.Split"""

    def __init__(self) -> None:
        check_pinned(SPLIT, SPLIT_SHA256)
        data = json.loads(SPLIT.read_text(encoding="utf-8"))
        self.salt: str = data["salt"]
        self.source_sha256: str = data["source_sha256"]
        self.site_of = {stem: site for site, stems in data["diagnosis"].items() for stem in stems}
        self.held = {c: set(keys) for c, keys in data["held_out_payloads"].items()}

    def payload_key(self, attack_class: str, row: dict) -> str:
        form = urlsplit(row["url"]).query if row["method"] == "GET" else row["data"]
        fields = parse_qs(form, keep_blank_values=True, errors="surrogateescape")
        if list(fields) != ["p"] or len(fields["p"]) != 1:
            raise ValueError(f"{attack_class}: a {row['method']} request without exactly one p parameter")
        h = hashlib.sha256(self.salt.encode())
        for part in (attack_class.encode(), fields["p"][0].encode("utf-8", "surrogateescape")):
            h.update(b"\0" + part)
        return h.hexdigest()[:16]


def needed_files() -> list[tuple[str, str]]:
    """(relative path, sha256) of every dataset file the diagnosis half reads"""
    out = []
    for line in FILES.read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ", 1)
        out.append((name, digest))
    return out


def check_datasets(datasets: Path) -> int:
    bad = []
    for i, (name, digest) in enumerate(needed_files(), start=1):
        path = datasets.joinpath(*name.split("/"))
        if not path.is_file():
            bad.append((i, "missing"))
        elif sha256(path) != digest:
            bad.append((i, "differs"))
    if bad:
        first = ", ".join(f"line {i} {why}" for i, why in bad[:5])
        raise SystemExit(f"{len(bad)} of the {len(needed_files())} dataset files in files.sha256 fail ({first})")
    return len(needed_files())


def prepared(session, row: dict):
    """(method, target, headers, body) as the WCP's client puts them on the wire, Host and framing left out - or the
    reason the WCP gets no answer for it"""
    import requests
    from urllib3.util.url import _encode_target

    headers = {k: v for k, v in row["headers"].items() if k.lower() != "host"}
    try:
        p = session.prepare_request(
            requests.Request(row["method"], "http://localhost" + row["url"], headers=headers, data=row["data"])
        )
        body = p.body or b""
        body = body.encode("utf-8") if isinstance(body, str) else body
        sent = [(k.encode("ascii"), str(v).encode("latin-1")) for k, v in p.headers.items()]
        path = p.path_url
        if path.startswith("//"):
            path = "/" + path.lstrip("/")
        target = _encode_target(path).encode("ascii")
    except (UnicodeEncodeError, ValueError, requests.RequestException):
        return UNSENDABLE_HEADER
    declared = p.headers.get("Content-Length")
    if declared is not None:
        try:
            if int(str(declared).strip()) > len(body):
                return STALE_LENGTH
        except ValueError:
            return BAD_LENGTH
    framing = (b"content-length", b"transfer-encoding")
    return p.method, target, [(k, v) for k, v in sent if k.lower() not in framing], body


def put(out, data: bytes | None) -> None:
    if data is None:
        out.write(struct.pack("<I", NULL))
    else:
        out.write(struct.pack("<I", len(data)))
        out.write(data)


def write_row(out, row_id: str, label: int, method: str, target: bytes, headers, body: bytes, groups) -> None:
    out.write(bytes([label]))
    put(out, row_id.encode("utf-8"))
    put(out, method.encode("ascii"))
    put(out, target)
    out.write(struct.pack("<I", len(headers)))
    for name, value in headers:
        put(out, name)
        put(out, value)
    put(out, body)
    for value in groups:
        put(out, None if value is None else str(value).encode("utf-8"))


def build(datasets: Path, rows_path: Path, report_path: Path) -> dict:
    import requests

    env = environment()
    if env["problems"]:
        raise SystemExit("the client is not the WCP's: " + "; ".join(env["problems"]))
    split = Split()
    check_pinned(CATEGORIES, CATEGORIES_SHA256)
    categories = json.loads(CATEGORIES.read_text(encoding="utf-8"))
    files = check_datasets(datasets)
    attacks = sorted(split.held)
    stems = sorted([*split.site_of, *attacks])
    session = requests.Session()
    # a netrc entry for localhost would add an Authorization header on one machine and not another
    session.trust_env = False
    counts: Counter = Counter()
    dropped: Counter = Counter()
    rows_path.parent.mkdir(parents=True, exist_ok=True)
    part = rows_path.with_name(rows_path.name + ".part")
    with open(part, "wb") as out:
        out.write(ROWS_MAGIC)
        for stem in stems:
            kind = "attack" if stem in split.held else "browsing"
            folder = "Malicious" if kind == "attack" else "Legitimate"
            data = json.loads((datasets / folder / f"{stem}.json").read_text(encoding="utf-8"))
            for test_id, row in enumerate(data, start=1):
                if kind == "attack":
                    key = split.payload_key(stem, row)
                    if key in split.held[stem]:
                        counts["attack held out, skipped"] += 1
                        continue
                    site, attack_class, category = None, stem, categories.get(stem) or stem
                else:
                    key, site, attack_class, category = None, split.site_of[stem], None, categories.get(stem)
                found = prepared(session, row)
                if isinstance(found, str):
                    dropped[(kind, found)] += 1
                    continue
                method, target, headers, body = found
                label = 1 if kind == "attack" else 0
                groups = (stem, test_id, kind, site, stem, category, attack_class, key, method)
                write_row(out, f"wcp:{stem}:{test_id}", label, method, target, headers, body, groups)
                counts[kind] += 1
        out.write(bytes([ROW_END]))
        out.write(struct.pack("<Q", counts["attack"] + counts["browsing"]))
    part.replace(rows_path)
    report = {
        "wcp_commit": WCP_COMMIT,
        "environment": env,
        "split_sha256": SPLIT_SHA256,
        "split_source_sha256": split.source_sha256,
        "categories_sha256": CATEGORIES_SHA256,
        "files_checked": files,
        "rows": {"browsing": counts["browsing"], "attack": counts["attack"]},
        "attack_held_out_skipped": counts["attack held out, skipped"],
        "unanswerable": [{"kind": k, "reason": r, "rows": n} for (k, r), n in sorted(dropped.items())],
    }
    report_path.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    return report


def download(url: str, path: Path) -> None:
    """a resumable download - a .part file carries on where it stopped"""
    import requests

    part = path.with_name(path.name + ".part")
    have = part.stat().st_size if part.exists() else 0
    headers = {"Range": f"bytes={have}-"} if have else {}
    with requests.get(url, headers=headers, stream=True, timeout=60) as r:
        if r.status_code == 416:
            part.replace(path)
            return
        r.raise_for_status()
        mode = "ab" if have and r.status_code == 206 else "wb"
        total = int(r.headers.get("Content-Length", 0)) + (have if mode == "ab" else 0)
        done = have if mode == "ab" else 0
        step = 1 << 30
        with open(part, mode) as f:
            for chunk in r.iter_content(1 << 20):
                f.write(chunk)
                done += len(chunk)
                if done // step != (done - len(chunk)) // step:
                    print(f"  {path.name}: {done / 1e9:.1f} of {total / 1e9:.1f} GB", flush=True)
    part.replace(path)


def fetch(to: Path) -> dict:
    """the WCP's two archives from open-appsec's own server, with only the files the diagnosis half reads extracted"""
    to.mkdir(parents=True, exist_ok=True)
    try:
        return {"files_checked": check_datasets(to)}
    except SystemExit:
        pass
    free = shutil.disk_usage(to).free
    if free < FREE_BYTES:
        raise SystemExit(f"{free / 1e9:.1f} GB free under {to}, and the WCP's data needs about 10 GB")
    wanted = {name for name, _ in needed_files()}
    out = {}
    for url in (MALICIOUS_URL, LEGITIMATE_URL):
        zip_path = to / url.rsplit("/", 1)[1]
        if not zip_path.exists():
            print(f"downloading {zip_path.name}", flush=True)
            download(url, zip_path)
        digest = sha256(zip_path)
        if url == MALICIOUS_URL and digest != MALICIOUS_ZIP_SHA256:
            zip_path.unlink()
            raise SystemExit(f"{zip_path.name} hashes to {digest}, pinned {MALICIOUS_ZIP_SHA256} - removed, run again")
        with zipfile.ZipFile(zip_path) as z:
            members = [m for m in z.namelist() if m in wanted]
            for m in members:
                target = to.joinpath(*m.split("/"))
                if not target.exists():
                    z.extract(m, to)
        out[zip_path.name] = {"sha256": digest, "extracted": len(members)}
    out["files_checked"] = check_datasets(to)
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("env")
    f = sub.add_parser("fetch")
    f.add_argument("--to", type=Path, required=True)
    b = sub.add_parser("build")
    b.add_argument("--datasets", type=Path, required=True)
    b.add_argument("--out", type=Path, required=True)
    b.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "env":
        print(json.dumps(environment()))
    elif args.command == "fetch":
        print(json.dumps(fetch(args.to)))
    else:
        report = build(args.datasets, args.out, args.report)
        print(json.dumps({"rows": report["rows"], "unanswerable": report["unanswerable"]}))


if __name__ == "__main__":
    main()
