# wcp-import

Builds Themis's `wcp-diag` and `themis-speed-1` sets from open-appsec's WAF Comparison Project. `themis wcp import` runs everything here; this folder is its Python half. How the sets are made and checked is in `docs/data1-integrity.md`.

| file | what it is |
|---|---|
| `wcp_import.py` | `env` checks the interpreter and client, `fetch` downloads and extracts the WCP's data, `build` writes the rows |
| `echo_test.py` | the acceptance test: the WCP's own client and Themis send the same rows to an echo server |
| `requirements.txt` | the WCP client's pins, installed with `--no-deps --only-binary :all:` |
| `split.json` | the diagnosis half of waf-ml-engine's frozen split, sha256 pinned in `wcp_import.py` |
| `categories.json` | the WCP repo's `assets/file_category_mapping.json` at 8ec8263, byte for byte |
| `files.sha256` | the 349 dataset files the diagnosis half reads |
| `speed-1.keys` | themis-speed-1's ids and kinds, in order |

Git keeps these files byte for byte (`.gitattributes`), so their sha256s hold on a Windows checkout.

## The venv

`themis wcp import` makes `data/wcp/venv` itself from a Python 3.12 it finds (`py -3.12` on Windows, `python3.12` elsewhere) or the one given with `--python`. To make the same venv by hand on Windows:

```
py -3.12 -m venv data\wcp\venv
data\wcp\venv\Scripts\python.exe -m pip install --no-deps --only-binary :all: -r tools\wcp-import\requirements.txt
data\wcp\venv\Scripts\python.exe -I tools\wcp-import\wcp_import.py env
```

On macOS and Linux it is `python3.12 -m venv data/wcp/venv` and `data/wcp/venv/bin/python`. `env` must print `"problems": []`.

## The echo test

Build the example once, then run the test under the venv:

```
cargo build --release -p themis-data --example wcp_echo
data/wcp/venv/bin/python -I tools/wcp-import/echo_test.py --datasets <WCP>/results/datasets --wcp-repo <WCP> --set data/wcp/wcp-diag.parquet --themis target/release/examples/wcp_echo
```

It exits non-zero when a pair differs in anything but where Content-Length sits.
