"""The echo acceptance test: the WCP's own client and Themis send the same rows, and the bytes received must match.

    python -I echo_test.py --datasets DIR --wcp-repo DIR --set data/wcp/wcp-diag.parquet --themis WCP_ECHO [--n 1000]

Run it under the importer's venv. WCP_ECHO is themis-data's wcp_echo example, built. It draws the rows (half browsing,
half attack, seeded), starts an echo server that keeps every request's raw bytes, sends each row through
helper.send_request as the WCP repo defines it - its source executed as is - and then through Themis. A pair passes
when the bytes are identical, or when they differ only in where Content-Length sits: the WCP's client keeps a stored
Content-Length at its stored place, and Themis writes it last. Any other difference fails the test. It prints counts
and, for a failure, which part differs with lengths and hashes, never the bytes.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import socket
import subprocess
import sys
import threading
import time
import typing
from collections import Counter
from pathlib import Path

SEED = "themis-wcp-echo-1"


def wcp_send_request(wcp_repo: Path):
    """helper.send_request from the WCP repo, its source run unchanged with only what it uses in scope"""
    import requests

    tree = ast.parse((wcp_repo / "helper.py").read_text(encoding="utf-8"))
    node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "send_request")
    scope = {"requests": requests, "time": time, **{k: getattr(typing, k) for k in ("Any", "Dict", "List", "Optional")}}
    exec(compile(ast.Module(body=[node], type_ignores=[]), "helper.py", "exec"), scope)
    return scope["send_request"]


class Echo:
    """records each connection's first request as received, answers 200 and closes"""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.received: list[bytes] = []
        self.lock = threading.Lock()
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.one, args=(conn,), daemon=True).start()

    def one(self, conn: socket.socket) -> None:
        with conn:
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                data += chunk
            head, _, rest = data.partition(b"\r\n\r\n")
            length = 0
            for line in head.split(b"\r\n")[1:]:
                name, _, value = line.partition(b":")
                if name.strip().lower() == b"content-length":
                    length = int(value.strip())
            while len(rest) < length:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                rest += chunk
            with self.lock:
                self.received.append(head + b"\r\n\r\n" + rest)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")

    def take(self) -> list[bytes]:
        with self.lock:
            out, self.received = self.received, []
        return out


def parts(raw: bytes):
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    headers = [tuple(line.split(b": ", 1)) for line in lines[1:]]
    return lines[0], headers, body


def short(data: bytes) -> str:
    return f"{len(data)} bytes {hashlib.sha256(data).hexdigest()[:12]}"


def compare(wcp: bytes, themis: bytes) -> tuple[str, str]:
    if wcp == themis:
        return "identical", ""
    line_a, headers_a, body_a = parts(wcp)
    line_b, headers_b, body_b = parts(themis)
    if line_a != line_b:
        return "other", f"request line: wcp {short(line_a)}, themis {short(line_b)}"
    if body_a != body_b:
        return "other", f"body: wcp {short(body_a)}, themis {short(body_b)}"
    framing = (b"content-length",)
    rest_a = [h for h in headers_a if h[0].lower() not in framing]
    rest_b = [h for h in headers_b if h[0].lower() not in framing]
    cl_a = [h for h in headers_a if h[0].lower() in framing]
    cl_b = [h for h in headers_b if h[0].lower() in framing]
    if rest_a == rest_b and [v for _, v in cl_a] == [v for _, v in cl_b]:
        if [n for n, _ in cl_a] != [n for n, _ in cl_b]:
            return "content-length position and spelling", ""
        return "content-length position", ""
    if rest_a != rest_b:
        names_a = [n for n, *_ in rest_a]
        names_b = [n for n, *_ in rest_b]
        if names_a != names_b:
            return "other", f"header names: wcp {len(names_a)} {short(b'|'.join(names_a))}, themis {len(names_b)}"
        k = next(i for i, (a, b) in enumerate(zip(rest_a, rest_b)) if a != b)
        return "other", f"header {k} value: wcp {short(b''.join(rest_a[k]))}, themis {short(b''.join(rest_b[k]))}"
    return "other", f"content-length values: wcp {len(cl_a)}, themis {len(cl_b)}"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--datasets", type=Path, required=True)
    parser.add_argument("--wcp-repo", type=Path, required=True)
    parser.add_argument("--set", type=Path, required=True)
    parser.add_argument("--themis", type=Path, required=True)
    parser.add_argument("--n", type=int, default=1000)
    parser.add_argument("--seed", default=SEED)
    parser.add_argument("--work", type=Path, default=None)
    args = parser.parse_args()
    work = args.work or args.set.parent
    ids_path = work / "echo-ids.txt"
    subprocess.run([str(args.themis), "pick", str(args.set), str(args.n), args.seed, str(ids_path)], check=True)
    ids = ids_path.read_text(encoding="utf-8").split()
    wanted: dict[str, list[int]] = {}
    for i in ids:
        _, stem, test_id = i.split(":")
        wanted.setdefault(stem, []).append(int(test_id))
    rows = {}
    for stem, test_ids in wanted.items():
        folder = "Legitimate" if stem.startswith("browsing_") else "Malicious"
        data = json.loads((args.datasets / folder / f"{stem}.json").read_text(encoding="utf-8"))
        for t in test_ids:
            rows[f"wcp:{stem}:{t}"] = data[t - 1]
    send_request = wcp_send_request(args.wcp_repo)
    echo = Echo()
    base = f"http://127.0.0.1:{echo.port}"
    statuses = Counter()
    for i in ids:
        row = rows[i]
        status, _ = send_request(row["method"], base + row["url"], dict(row["headers"]), row["data"])
        statuses[status] += 1
    wcp = echo.take()
    subprocess.run([str(args.themis), "send", str(args.set), str(ids_path), f"127.0.0.1:{echo.port}"], check=True)
    themis = echo.take()
    if len(wcp) != len(ids) or len(themis) != len(ids):
        raise SystemExit(f"received {len(wcp)} wcp and {len(themis)} themis requests for {len(ids)} rows")
    kinds = Counter()
    failures = []
    for i, a, b in zip(ids, wcp, themis):
        kind, detail = compare(a, b)
        kinds[kind] += 1
        if kind == "other":
            failures.append(f"{i.split(':')[0]} row {ids.index(i)}: {detail}")
    attack = sum(1 for i in ids if not i.split(":")[1].startswith("browsing_"))
    print(json.dumps({"rows": len(ids), "attack": attack, "seed": args.seed, "wcp_status": dict(statuses), **kinds}))
    for f in failures[:20]:
        print("  " + f)
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
