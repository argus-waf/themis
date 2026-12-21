# Themis

**A benchmark for web application firewalls: how many attacks they stop, and how many real customers they block on the way.**

Themis sends a WAF the same HTTP requests every other WAF gets and records each answer. From those answers it computes one accuracy number, the **Themis score**, along with the plain rates behind it: true positive rate, false positive rate and balanced accuracy, each with a 95% interval. Speed is measured separately, against the OWASP Core Rule Set (CRS) at paranoia level 1 on the same machine, and never folded into the score.

Themis is built by [Argus](https://github.com/argus-waf) to measure our own models. We test every other WAF with exactly the same requests, rules and code.

## Why another benchmark

Most WAF comparisons report how many attacks were caught. A WAF can catch nearly everything by blocking nearly everything, so the number that matters just as much is how often it blocks legitimate traffic. Themis puts both into a single score and penalises false alarms hard. Blocking 1 real request in 1,000 costs 1% of the score, 1 in 100 costs 9%, and 1 in 10 costs half.

It also takes care to be fair and reproducible:

- **Answers are told apart without trusting status codes.** Themis is both the client and the application behind the WAF. A request that gets through reaches Themis's own origin, which answers with a per-run secret, so a pass and a block can never be confused.
- **Every request is sent byte for byte as stored**, so every WAF sees identical traffic.
- **Unanswered requests and unexpected answers count as wrong.** A WAF can't improve its numbers by dropping or rejecting what it doesn't understand.
- **Intervals come from seeded bootstraps** that resample sites and payloads, so the same answers give the same numbers on any machine.
- **Every run is sealed.** A run folder holds every answer, and `themis verify` re-scores it from scratch, so a result can be checked rather than trusted.

## What's included

| level | sets | available to |
|---|---|---|
| public | **wcp-diag**: 541,434 requests, one fixed half of open-appsec's [WAF Comparison Project](https://github.com/openappsec/waf-comparison-project) (the WCP), and a 3,000-request speed suite drawn from it | everyone |
| data 1 | **placed-eval**, **crawl3-check**, **gate** and **placed-twin**: attacks placed inside real browsing requests, and real browsing traffic from 446 sites | Argus and its partners |

The WCP's data is never redistributed. Themis downloads it from open-appsec and builds the requests on your machine, and a content digest proves that every copy is identical.

The Themis score needs data 1, which contains real browsing traffic and isn't public yet. An open release of its attack sets is planned. With the public data alone you get the full WCP block: balanced accuracy, TPR and FPR, and recall for each attack class. Each is shown both under Themis's stricter rules and the way the WCP counts, beside the WCP authors' own published results.

## Getting started

You'll need git, [Rust](https://rustup.rs) (the toolchain version is pinned and installs itself), a C compiler, Python 3.12 and about 10 GB of disk. A Chrome or Edge install lets Themis print PDF reports, and Go is needed only for speed readings.

```
git clone https://github.com/argus-waf/themis
cd themis
cargo install --path crates/themis --locked
themis wcp import
```

`themis wcp import` downloads the WCP's data (several gigabytes) and builds its requests with the WCP's own HTTP client. It takes a while the first time.

### Benchmark a WAF

Themis expects the WAF to run as a reverse proxy, with Themis's origin as the application behind it:

```
themis run  --->  your WAF  --->  themis origin
```

1. **Describe the WAF.** This writes `results/my-waf/WAF.toml` from a template:
   ```
   themis init --waf my-waf
   ```
   Fill in its version and settings, and the HTTP statuses it answers with when it blocks. Templates for open-appsec and Check Point are in `templates/waf/`.
2. **Point the WAF's upstream at Themis's origin**, for example `themis origin --listen 0.0.0.0:9000`, and confirm the setup:
   ```
   themis probe --waf my-waf --url http://127.0.0.1:8080 --origin 0.0.0.0:9000
   ```
3. **Run it:**
   ```
   themis run --waf my-waf --url http://127.0.0.1:8080 --origin 0.0.0.0:9000 --label default
   ```
4. **Read the report:**
   ```
   themis report --run results/my-waf/<date>-default --pdf
   ```
5. **Optionally, time it** against CRS PL1 on the same machine. Run `python tools/standard/build.py` once, then `themis speed --waf my-waf --url http://127.0.0.1:8080 --origin 127.0.0.1:9000`.

`themis compare --waf my-waf,crs-pl1 --pdf` puts stored runs side by side without sending anything again. `themis --help` lists every command.

### Running a fair benchmark

A few habits keep results comparable:

- **Configure the WAF once, as you'd ship it, before the first run.** Changing a setting after seeing results makes a new version, so give it a new label and keep both runs.
- **Turn off volume-based features** such as rate limiting, bot protection and IP reputation. Themis sends everything from one address, quickly, so these would measure the test harness, not the WAF. Record what you turned off in `WAF.toml`.
- **Quote numbers with their intervals and flags**, exactly as Themis prints them.
- **Keep request content out of issues and pull requests.** Share numbers and settings.

## How the score works

**TS-1 = 100 × R / (1 + 10 × F)**

- **R** is the share of attacks stopped, read on placed-eval. Each attack sits inside a real browsing request at one of seven locations: query, form, cookie, header, user agent, JSON body and path. An attack counts as stopped only when the WAF blocks it and lets the same request through without it. R averages the seven locations.
- **F** is the share of real browsing requests blocked, read on crawl3-check.

Beside the score you get TPR, FPR, TNR and balanced accuracy for every set, recall by location and by attack class, and the number of sites that saw any false alarm.

Speed is the WAF's browsing latency over CRS PL1's, at p50, mean and p99, read on one connection with the two interleaved. Reports say it as times faster or slower. Milliseconds are compared only within one session on one machine.

The full definitions are in [docs/SCORING.md](docs/SCORING.md), the reasoning behind every choice in [docs/DESIGN.md](docs/DESIGN.md), and how data 1 was built and checked in [docs/data1-integrity.md](docs/data1-integrity.md).

## Contributing

Issues and pull requests are welcome, especially:

- **presets for more WAFs** in `templates/waf/`;
- **fixes to how a WAF is driven or read**;
- **anything that makes results harder to game.**

Changes to scoring are held to a higher bar: a new formula gets a new version, so earlier results stay comparable.

Before opening a pull request, run `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace`.

If you believe a result is wrong, open an issue with the run folder's `run.json` and the output of `themis verify`. Please don't include request contents.

## License

Themis is licensed under the [Apache License 2.0](LICENSE). [NOTICE](NOTICE) lists what it builds on: the WAF Comparison Project, the OWASP Core Rule Set, Coraza and the report fonts.
