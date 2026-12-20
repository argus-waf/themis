# data-1 integrity

This is what converting v10 to data-1 changed, what the placed-row check found in placed-eval and placed-twin, what the rebuild fixed, and which request features tell the labels apart. It holds counts only. No value, site or host appears here.

To reproduce it, run `cargo run --release -p themis-data --example integrity` (all three stages from `data/v10`), `cargo run --release -p themis-data --example convert` (the conversion counts, also kept in `sets/data-1.toml`) and `cargo run --release -p themis-data --example shortcuts` (the label-shortcut tables, read from the manifest). `themis_data::integrity(root, &manifest)` reads the data-1 stage from the set files, and it matches the example's last stage.

## The conversion

| set | rows in | rows out | Content-Length dropped | own Host kept | double slash collapsed | wrapped rows | wrap headers added | body_encoded | long_target |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| crawl3-check | 124,984 | 124,984 | 17,460 | 0 | 0 | 0 | 0 | 15 | 29 |
| gate | 10,538 | 10,538 | 0 | 12 | 0 | 10,538 | 41,949 | 0 | 0 |
| placed-eval | 23,894 | 23,894 | 10,151 | 0 | 0 | 0 | 0 | 30 | 0 |
| placed-twin | 28,729 | 28,729 | 9,382 | 5 | 1 | 3,494 | 13,938 | 28 | 22 |

- No row in v10 has Transfer-Encoding, a header name that is not a token, or a header value with a control byte, so no stored row was left out.
- The 16 gate attacks that no client can send were never in v10's file. data-1's manifest counts them by family: 9 crlf_injection (7 append, 2 replace) and 7 ssrf (7 append), all in a header. They leave every denominator.
- crawl3-check has 119,652 distinct keys, one per site and identical request. F counts a repeat once per site.
- crawl3-check gains `third_party` (`first-party` or `third-party`; 76,515 third-party rows) and `host_hash` from waf-ml-engine's frozen crawl3 source, which v10 exported row for row. The conversion reads the source only when its sha256 is the pinned one, and only when every row has v10's site and method, which all 124,984 do. `host_hash` is the first 16 hex digits of the sha256 of the salt in the manifest, a 0x1f byte and the host.
- The wrap adds a User-Agent, Accept, Accept-Language and Accept-Encoding where a gate row or a placed-twin native lacks the name. The bytes are the same for every row and both labels. The set is the desktop Chrome that most placed-twin carriers come from: its User-Agent (583 of the 1,000 carriers), Accept-Language (925) and Accept-Encoding (930), with Chrome's navigation Accept (111). A first wrap, with a Windows Chrome User-Agent and Accept-Language `en-US,en;q=0.9`, matched almost no carrier on those two headers, and the label-shortcut check flagged both on the twin natives. This one matches the carriers, so the twin's natives no longer stand out by the wrap.

## The placed-row check

Every placed row is compared with its carrier, the row of role `carrier` with the same `carrier_id`. The check counts each way the two differ beyond the placed value, by location:

- `method`: the method changed.
- `target`: the target changed outside the placement.
- `header_added`, `header_removed`, `header_changed`: by name, case ignored, leaving out the placement's own header (Cookie, `x-probe-data` or User-Agent) and the three headers counted on their own.
- `header_reordered`: the headers both rows hold stand in another order. This one includes the placement's own header and Content-Type, since a placement that moves the header it writes leaves a mark.
- `header_case`: a name spelled otherwise than the carrier spells it, or capitalized where every carrier name is lowercase.
- `content_type`, `content_length`, `accept_encoding`: the header's values differ.
- `body_changed`: a placement outside the body changed the body.
- `body_replaced`: a form or json placement dropped a carrier body of the other kind.
- `body_reserialized`: a form or json placement rewrote the carrier's own body beyond adding the value.
- `placement_not_found`: the value is not where its location puts it.

The placed value is then looked for in the payload's native row, the row of role `native` with the same `attack_class` and `payload_id`. The search is by bytes: raw, percent-quoted, quoted with plus, and inside the form-decoded query and body values. When that fails, one more percent-decoding of those values is tried, and a find there counts as `value_encoded_in_native`. Otherwise the row counts as `value_not_in_native`. A row is clean when it has none of these.

Every placed row in both sets has its carrier and its native. `target`, `header_added`, `header_removed`, `header_changed`, `accept_encoding`, `body_changed`, `placement_not_found` and `value_not_in_native` are 0 at every stage. The tables leave those columns out.

### v10 as exported

placed-eval: 19,963 placed rows, 10,254 clean.

| location | placed | clean | method | header_reordered | header_case | content_type | content_length | body_replaced | body_reserialized | value_encoded_in_native |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| query | 2,931 | 2,627 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 304 |
| form | 2,931 | 0 | 2,107 | 890 | 542 | 2,870 | 2,931 | 670 | 0 | 304 |
| cookie | 2,931 | 2,627 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 304 |
| header | 2,661 | 2,384 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 277 |
| user_agent | 2,661 | 0 | 0 | 2,661 | 1,051 | 0 | 0 | 0 | 0 | 277 |
| json | 2,931 | 0 | 2,092 | 903 | 555 | 2,605 | 2,931 | 449 | 297 | 304 |
| path | 2,917 | 2,616 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 301 |

placed-twin: 24,235 placed rows, 12,673 clean.

| location | placed | clean | method | header_reordered | header_case | content_type | content_length | body_replaced | body_reserialized |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| query | 3,494 | 3,494 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| form | 3,494 | 0 | 3,044 | 501 | 2,901 | 3,468 | 3,494 | 337 | 0 |
| cookie | 3,494 | 2,301 | 0 | 0 | 1,193 | 0 | 0 | 0 | 0 |
| header | 3,388 | 3,388 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| user_agent | 3,388 | 7 | 0 | 946 | 2,816 | 0 | 0 | 0 | 0 |
| json | 3,494 | 0 | 3,067 | 484 | 2,922 | 3,354 | 3,494 | 242 | 84 |
| path | 3,483 | 3,483 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### What the conversion fixed

Every form and json placement in v10 declared its own Content-Length and moved it to the end of the header block. data-1 stores no Content-Length, and the sender writes it from the body. That clears `content_length` on 5,862 placed-eval rows and 6,988 placed-twin rows. For some rows the moved Content-Length was the only header out of order, so `header_reordered` falls from 890 to 820 (form) and 903 to 815 (json) in placed-eval, and from 501 to 381 and 484 to 385 in placed-twin. No row becomes clean from the conversion alone, because each of these rows still has another difference.

### What the rebuild fixed

Where it is safe, data-1 rebuilds a placed row from its carrier. It takes the carrier's own header block, in its order and spelling, and writes the placement's User-Agent, Cookie or Content-Type where the carrier holds that header. Where the carrier holds none, the header is appended, in lowercase when every carrier name is lowercase. A json placement's member is added to the carrier's own JSON bytes before the closing brace. A rebuilt row must hold the same headers by name and value, and its body the same JSON value. Otherwise the row stays as v10 wrote it.

That rebuilt 4,297 placed-eval rows and 10,476 placed-twin rows:

- user_agent: v10 dropped the carrier's User-Agent and appended the placed one last. That moved it in all 2,661 placed-eval rows and 946 placed-twin rows, and changed its spelling in 1,051 and 2,816. None remain.
- form and json: v10 moved Content-Type to the end (820 and 815 placed-eval rows, 381 and 385 placed-twin rows) and spelled it otherwise than the carrier (522 and 521, 2,901 and 2,922). None remain.
- cookie: v10 appended a capitalized Cookie to 1,193 placed-twin carriers whose names are all lowercase. None remain.
- json: v10 re-serialized the carrier's JSON object, which changed its spacing and escapes (297 placed-eval rows, 84 placed-twin rows). None remain.

Clean rows rise from 10,254 to 12,920 of 19,963 in placed-eval, and from 12,673 to 17,353 of 24,235 in placed-twin.

### What remains in data-1

placed-eval: 19,963 placed rows, 12,920 clean.

| location | placed | clean | method | content_type | body_replaced | value_encoded_in_native |
|---|---:|---:|---:|---:|---:|---:|
| query | 2,931 | 2,627 | 0 | 0 | 0 | 304 |
| form | 2,931 | 52 | 2,107 | 2,870 | 670 | 304 |
| cookie | 2,931 | 2,627 | 0 | 0 | 0 | 304 |
| header | 2,661 | 2,384 | 0 | 0 | 0 | 277 |
| user_agent | 2,661 | 2,384 | 0 | 0 | 0 | 277 |
| json | 2,931 | 230 | 2,092 | 2,605 | 449 | 304 |
| path | 2,917 | 2,616 | 0 | 0 | 0 | 301 |

placed-twin: 24,235 placed rows, 17,353 clean.

| location | placed | clean | method | content_type | body_replaced |
|---|---:|---:|---:|---:|---:|
| query | 3,494 | 3,494 | 0 | 0 | 0 |
| form | 3,494 | 11 | 3,044 | 3,468 | 337 |
| cookie | 3,494 | 3,494 | 0 | 0 | 0 |
| header | 3,388 | 3,388 | 0 | 0 | 0 |
| user_agent | 3,388 | 3,388 | 0 | 0 | 0 |
| json | 3,494 | 95 | 3,067 | 3,354 | 242 |
| path | 3,483 | 3,483 | 0 | 0 | 0 |

Two kinds remain.

- **What a body location means.** A form or json placement on a carrier with no body of that kind has to become a request with one. The method changes to POST, a Content-Type is added or replaced, and a carrier body of the other kind is dropped. Repairing that would mean moving the payload to another carrier, so these rows are counted and left as they are.
- **304 placed-eval payloads whose native says less than the placement** (287 traversal, 9 xxe, 8 sqli; 2,071 placed rows). v10 took each payload from the WCP row's query, decoded once. The WCP's client re-encodes every percent sign of a query that holds one stray percent sign, so the native row, which is what the WCP sends, carries the value percent-encoded once more. All 304 natives show that re-encoding, and one more decoding finds the value in each. The placed rows carry a value the WCP never sent in its own request. So for these payloads, placed against native compares two different strings as well as two locations. Placing the value the native delivers would fix it, but it would change attack content rather than the diff from the carrier, so data-1 leaves it and reports it. placed-twin has none of these.

The header location writes its value under its own header name, which no carrier or native holds. That is the location's design, not a defect of the rebuild. The label-shortcut check reports it.

## Label shortcuts

The check looks for request features whose share among attacks and among benign rows differs by more than 0.2, or where one share is above 5 times the other on at least 50 rows. The features are the method, whether there is a body, each header name (present, or absent when only the missing side passes), name=value for the protocol-token headers (Connection, Accept, Accept-Encoding, Accept-Language, Content-Type, Cache-Control, Upgrade-Insecure-Requests and Sec-Fetch-*), and the User-Agent as a hash and length. A value outside a plain token grammar shows as its hash. Each feature counts once per row. The manifest keeps the results per set: `shortcuts` for data-1 and `conversion.source_shortcuts` for v10. crawl3-check has one label, so it has none. `themis_data::shortcuts` runs on any rows.

### gate (1,778 attacks, 8,760 benign)

| feature | key | v10 attacks | v10 benign | data-1 attacks | data-1 benign |
|---|---|---:|---:|---:|---:|
| header-name | `referer` | 0.0% | 2.3% | 0.0% | 2.3% |
| header-name | `user-agent` | 0.0% | 1.8% | - | - |

The wrap removed the User-Agent tell. Benign gate fields in a Referer header remain, and no attack field sits there. That is how the gate pack was built.

### placed-eval (22,894 attacks, 1,000 benign)

| feature | key | v10 attacks | v10 benign | data-1 attacks | data-1 benign |
|---|---|---:|---:|---:|---:|
| header-absent | `accept-language` | 14.1% | 1.5% | 14.1% | 1.5% |
| header-absent | `sec-fetch-dest` | 13.9% | 1.3% | 13.9% | 1.3% |
| header-absent | `sec-fetch-mode` | 13.9% | 1.3% | 13.9% | 1.3% |
| header-absent | `sec-fetch-site` | 13.9% | 1.3% | 13.9% | 1.3% |
| header-name | `x-probe-data` | 11.6% | 0.0% | 11.6% | 0.0% |
| header-value | `accept-encoding=gzip, deflate, zstd` | 12.8% | 0.0% | 12.8% | 0.0% |
| header-value | `connection=close` | 12.8% | 0.0% | 12.8% | 0.0% |
| header-value | `content-type=application/x-www-form-urlencoded` | 13.8% | 1.8% | 13.8% | 1.8% |
| user-agent | `sha256:5f6b97ebbd2d len 80` | 12.8% | 0.0% | 12.8% | 0.0% |

The 2,931 natives are 12.8% of the attacks. They are the WCP's own requests as its client sends them, so they carry `Connection: close`, the client's Accept-Encoding and one fixed User-Agent, and lack a browser's Accept-Language and Sec-Fetch headers. No carrier has any of that. This is the tell verify-1 G3 predicted for the WCP's attack rows, and data-1 keeps it because these natives are not wrapped. A subject can tell a placed-eval native from a carrier by its headers alone. placed-eval is in the score, so read its native rows with that in mind. The probe header is the header location's own name, and form placements add their Content-Type.

### placed-twin (27,729 attacks, 1,000 benign)

| feature | key | v10 attacks | v10 benign | data-1 attacks | data-1 benign |
|---|---|---:|---:|---:|---:|
| has-body | `false` | 63.0% | 90.3% | 63.0% | 90.3% |
| has-body | `true` | 37.0% | 9.7% | 37.0% | 9.7% |
| header-absent | `accept` | 12.6% | 0.0% | - | - |
| header-absent | `accept-encoding` | 12.6% | 0.0% | - | - |
| header-absent | `accept-language` | 12.6% | 0.0% | - | - |
| header-absent | `sec-fetch-dest` | 13.1% | 0.6% | 13.1% | 0.6% |
| header-absent | `sec-fetch-mode` | 13.1% | 0.6% | 13.1% | 0.6% |
| header-absent | `sec-fetch-site` | 13.1% | 0.6% | 13.1% | 0.6% |
| header-absent | `user-agent` | 12.5% | 0.0% | - | - |
| header-name | `content-length` | 33.4% | 12.7% | - | - |
| header-name | `content-type` | 37.9% | 11.2% | 37.9% | 11.2% |
| header-name | `x-probe-data` | 12.2% | 0.0% | 12.2% | 0.0% |
| header-value | `content-type=application/x-www-form-urlencoded` | 18.5% | 0.8% | 18.5% | 0.8% |
| method | `DELETE` | 0.3% | 0.0% | 0.3% | 0.0% |
| method | `GET` | 59.7% | 87.1% | 59.7% | 87.1% |
| method | `PATCH` | 0.7% | 0.0% | 0.7% | 0.0% |
| method | `POST` | 37.9% | 12.7% | 37.9% | 12.7% |
| method | `PUT` | 1.2% | 0.0% | 1.2% | 0.0% |

The wrap removed the natives' missing User-Agent, Accept, Accept-Language and Accept-Encoding, and dropping Content-Length removed its tell. The natives still lack Sec-Fetch headers, which a fixed set cannot fill for every kind of request. Method, body and Content-Type follow from the body locations and from the natives' own methods.

## wcp-diag and themis-speed-1

Themis never ships the WCP's rows. `themis wcp import` builds them on each machine, and the content digest pinned in `sets/data-1.toml` proves every copy is the same.

**How it builds them.** `tools/wcp-import/wcp_import.py` runs under Python 3.12 in a venv holding the WCP client's pins (`requirements.txt`: requests 2.32.5, urllib3 2.8.0, brotli 1.2.1 and their three dependencies). It refuses the venv when zstandard is importable, since that adds zstd to Accept-Encoding. It reads the WCP's datasets at commit 8ec8263, each of the 349 files it opens checked against `files.sha256`, and the diagnosis half of waf-ml-engine's frozen split (`split.json`, cut from `runs/wcp/v8-split.json`, sha256 `90a52788...`). It prepares each request as `wcp_build.prepared` does, with three changes that make it the wire rather than the WAF's reading of it:

- header values keep their trailing spaces;
- the target goes through requests' collapse of a leading double slash and urllib3's own `_encode_target`, which percent-encodes and upper-cases escapes;
- Host, Content-Length and Transfer-Encoding are left to Themis.

The rows come out in (test_name, test_id) order. Their ids, labels and all nine grouping columns equal `data/v10/wcp_diag_keys.parquet` row for row (541,434 rows: 504,470 browsing, 36,964 attacks). 14,297 browsing rows are left out because the WCP gets no answer for them: 14,246 declare a Content-Length above their body, and 51 carry a header the client refuses.

**The echo test.** `tools/wcp-import/echo_test.py` sends seeded rows through the WCP's own `helper.send_request`, its source run as is, and through `themis_replay::encode`, to one echo server that keeps the raw bytes. Every pair matched apart from where Content-Length sits:

| draw | rows | identical | Content-Length placed elsewhere | and spelled as stored | other |
|---|---:|---:|---:|---:|---:|
| seed `themis-wcp-echo-1`, half attacks | 1,000 | 862 | 136 | 2 | 0 |
| seed `themis-wcp-echo-wide`, half attacks | 40,000 | 34,753 | 5,085 | 162 | 0 |

The WCP's client keeps a stored Content-Length at its stored place and spelling, and only updates its value. Themis writes `Content-Length` last.

**The content digest** is sha256 over the rows in file order, each fed as its id's length (u64, little-endian), the id, the label byte and `themis_core::request_digest` of the request (`themis_data::wcp::content_digest`). It reads only what the rows hold, so a parquet encoding cannot move it. The pins were made on the Mac on 2026-12-20 after the echo test passed, and a second build reproduced them and the file sha256s:

| set | rows | content digest | file sha256 |
|---|---:|---|---|
| wcp-diag | 541,434 | `67b7177da798bea084235c25fcbc356cd6ec794e091a841a309c036b8cbca933` | `c93d3b17...` |
| themis-speed-1 | 3,000 | `1a15d7b643c4944bd26e9539412859068120f882af4daff183c3a0ee45705b7f` | `dc7b1eb4...` |

themis-speed-1 is v9-speed-1's 3,000 requests (2,000 browsing, 1,000 attacks), drawn from wcp-diag by `tools/wcp-import/speed-1.keys` in that list's order, with a `kind` column. Its rows are wcp-diag's, so they carry this client's headers, not those of the requests version v9-speed-1 was timed with.
