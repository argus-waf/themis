# Themis, the Argus benchmark

Themis measures how well a web application firewall (WAF) stops attacks without blocking real customers. It sends every WAF the same 729,579 HTTP requests, among them half of open-appsec's well-known WAF Comparison Project, records each answer, and turns the answers into one accuracy number, **the Themis score**, with the plain rates beside it: TPR, FPR and balanced accuracy. A second figure, kept apart from the score, says how fast the WAF is next to CRS PL1 timed on the same machine.

It was built for Argus's two models and the pipeline they form (Titan, Hermes and Argus), and it tests any other WAF the same way. Every run is written into this repo under `results/`, so one report can put every WAF side by side.

**Status, 2026-12-20:** Themis is being built, for use from 2026-12-22. Until this line is gone, the commands below describe the tool being built: wait for it before running anything.

## If you are an AI agent handed this repo

You are almost certainly here to benchmark one WAF and submit the run.

1. Read the [ground rules](#ground-rules). They are short, and they decide whether your run is accepted.
2. Follow [Benchmark a WAF](#benchmark-a-waf) from step 0, in order. Every step ends with a **Check**. Start the next step only when the check passes.
3. When a check fails, find the symptom in [When something fails](#when-something-fails). If it isn't there, stop and give your human the step number, the exact command and its full output.

Everything you need is in this repo. Running Argus's own models is a separate path for the Argus team, in [docs/RUNBOOK.md](docs/RUNBOOK.md).

## Ground rules

These keep every run comparable with every other. A run that breaks one is rejected, however good its numbers.

1. **Themis is the measuring instrument: run it as committed.** When it fails, stop and report the failure, and leave its code, data and scoring as they are. `themis verify` re-scores every submitted run from its raw answers, and a run made with changed code fails it.
2. **Configure the WAF once, the way you would ship it to a customer, before the first run.** Write that configuration into its `WAF.toml`. A setting changed after you have seen a result makes a new version of the WAF: give it a new label, run it again, and keep both runs. Tuning a WAF on this benchmark's answers is what the benchmark exists to catch.
3. **Themis writes `results/`. Commit its files exactly as it wrote them.** Every file is hashed, and `themis check` refuses a folder edited by hand.
4. **Quote numbers exactly as Themis prints them, with their intervals and flags.** When a run carries a flag (`degraded`, `as_served`, `busy`, `cache_suspected`), the flag goes in the first line of anything you write about it.
5. **Keep request content inside Themis.** Commits, pull requests, issues and chat carry numbers and settings only: no request bodies, no attack strings, no site names. The WAF's own logs hold request content, so they stay out of git.
6. **crawl3-check, the set of real browsing traffic, is read only by `themis run`.** Themis keeps totals for it and never per-request answers. Leave the file itself closed: don't open it, sample it or export from it.

## Benchmark a WAF

This path is for a WAF deployed as a reverse proxy in front of an application, which is how open-appsec, Check Point and most WAFs run. Themis plays both sides: it sends the requests, and it is the application behind the WAF.

```
themis run  --->  your WAF  --->  themis origin
 (client)                         (the application)
```

A request the WAF lets through reaches the origin, which answers 200 with a header carrying the run's random nonce. A request the WAF stops comes back without the nonce. That is how Themis tells a pass from a block without trusting a status code.

### Step 0. What you need

| need | why | check |
|---|---|---|
| git, and GitHub's `gh` signed in to an account that can read `argus-waf/argus-themis` | the code and the data | `gh repo view argus-waf/argus-themis` prints the repo |
| Rust, installed with [rustup](https://rustup.rs) | builds Themis. `rust-toolchain.toml` pins the version, and rustup installs it on the first build | `cargo --version` prints a version |
| a C compiler: the Visual Studio C++ build tools on Windows (rustup's installer offers them), the Xcode command line tools on macOS, `gcc` or `clang` on Linux | some of Themis's libraries compile C code | step 1 builds |
| the WAF under test, installed, with an upstream you can point at an address you choose | the subject | its own docs |
| for the WCP, which every run includes by default: Python 3.12, exactly that version | builds the WCP's requests with the WCP's own HTTP client, so they match what the WCP sends byte for byte | `python3.12 --version`, or `py -3.12 --version` on Windows |
| for the WCP: about 10 GB of free disk | the WCP's data | `themis wcp import` checks it |
| Chrome or Edge | prints the PDF report | step 7 |
| only for step 6: Go, and a machine you can leave idle | builds the CRS PL1 reference, and timing needs a quiet machine | `go version` |

**Check:** every row's check passes. The exceptions: step 6's row when you will skip that step, and the two WCP rows when you will run with `--no-wcp`.

### Step 1. Build Themis

```
git clone https://github.com/argus-waf/argus-themis
cd argus-themis
cargo install --path crates/themis --locked
```

This puts `themis` on your PATH (`themis.exe` on Windows). Run every later command from the repo's root folder.

**Check:** `themis --version` prints a version and a commit.

### Step 2. Get the data

```
themis fetch
```

It downloads data 1, the sets every run reads, into `data/` (git ignores it) and checks each file's sha256.

**Check:** it ends by reporting that every file matches.

Then build the WCP's half, which every run includes by default:

```
themis wcp import
```

It downloads the WCP's data from open-appsec's own servers, then builds the 541,434 requests exactly as the WCP's client sends them, in a Python environment it creates with the WCP's pinned libraries. It takes a while: the download is several gigabytes. Themis never ships this data itself; every machine builds its own copy from the source, and the check proves all the copies are identical.

**Check:** it ends by reporting that the built set's digest matches the one in data 1's manifest.

Skip `themis wcp import` only when your human has decided to leave the WCP out. Then add `--no-wcp` to step 5's command.

### Step 3. Describe your WAF

Pick a short lowercase slug for the WAF (`open-appsec`, `check-point`). Then:

```
themis init --waf open-appsec
```

This creates `results/open-appsec/WAF.toml` from the matching template in `templates/waf/`, or from the generic one. Fill in every field the file marks as required. The important ones:

- **owner**: your GitHub handle.
- **version and settings**: the product version, the protection mode and profile (for example open-appsec's mode and minimum confidence), whether it learns from traffic and its learning state, and when its rules or models were last updated.
- **block**: every HTTP status the WAF answers with when it stops a request on purpose (its block page), and whether it ever stops a request by resetting the connection. An answer that is neither a pass nor a declared block counts as wrong both ways, so declare all of them and only them.
- **features off for the run**: anything that reacts to volume or source rather than content, such as rate limiting, bot or DDoS protection and IP reputation. Themis sends everything from one address, quickly, so leave those off and record that you did.
- **host**: the name the WAF's asset or site expects, such as `shop.example`, never an IP. Left empty, a URL with an IP sends `localhost` with its port.

**Check:** `themis check --waf open-appsec` reports the file as valid.

### Step 4. Put the WAF in front of Themis's origin

1. Start the origin and leave it running while you set up the WAF:
   ```
   themis origin --listen 0.0.0.0:9000
   ```
   Use `127.0.0.1:9000` instead when the WAF runs on this machine outside a container.
2. Point the WAF's upstream (its protected application) at that address. A WAF in Docker reaches the host as `host.docker.internal:9000` on Docker Desktop, or by the host's LAN address on Linux.
3. Stop the origin with Ctrl+C. Every later command starts its own on the same address.
4. Run the start-up probes:
   ```
   themis probe --waf open-appsec --url http://127.0.0.1:8080 --origin 0.0.0.0:9000
   ```
   `--url` is where the WAF listens.

**Check:** all three probes pass: the benign request is allowed, the known attack is blocked, and the origin's nonce comes back on the allowed one.

The two requests are fixed rows of placed-eval, `placed-eval:carrier:224` and `placed-eval:native:sqli:200`, the same for every WAF. Every reference (CRS PL1 to PL4, libinjection, Titan and Hermes) answered both correctly when they were picked, so a failed probe points at the WAF's setup.

### Step 5. Run the benchmark

```
themis run --waf open-appsec --url http://127.0.0.1:8080 --origin 0.0.0.0:9000 --label critical --runner <your-github-handle>
```

- **`--label`** names this configuration, such as the profile, and becomes part of the run's folder name.
- It runs the probes, then sends all five sets: 729,579 requests. At 1,000 requests a second that is about 12 minutes; a slower WAF takes longer.
- **`--no-wcp`** leaves the WCP out: 188,145 requests, about 3 minutes at that rate. The run is still valid, and its report says the WCP wasn't run. Leave the machine and the WAF alone while it runs.
- It writes `results/open-appsec/<date>-critical/`.

**Check:** the last lines print the run folder and `status: complete`. Any other status is in [When something fails](#when-something-fails).

### Step 6. Time it (only when the WAF runs on this machine)

Skip this step for a WAF reached over a network: its time would mostly be the network's.

```
python tools/standard/build.py
themis speed --waf open-appsec --url http://127.0.0.1:8080 --origin 127.0.0.1:9000
```

The first command builds the CRS PL1 reference into `bin/`, once. The second times 3,000 requests against the WAF and against CRS PL1, interleaved, on one connection, in the same session. Close everything else on the machine first. A busy machine is refused, and that refusal is the right outcome: a busy reading never counts.

Themis starts the servers it knows itself: the reference, and Titan, Hermes or the CRS levels when one of them is the subject. Each gets a copy with its manifest's speed settings on a free port, stopped when the reading ends, so servers you started by hand for step 5 keep running untouched and are for accuracy runs only. Your own WAF, which Themis can't start, is timed as it runs at `--url`. `--use-running` times servers you started yourself instead, and is refused when one's settings contradict its manifest's speed settings.

**Check:** it ends with the run folder's `speed/speed.json` written and no `busy` or `cache_suspected` flag. A WAF that can't be held to one CPU core is timed as it runs and flagged `as_served`, which is expected for a vendor product.

### Step 7. Read the report

```
themis report --run results/open-appsec/<date>-critical --pdf
```

**Check:** the run folder now holds `scorecard.md`, `report.md`, `report.html` and `report.pdf`.

Show your human the scorecard's first block exactly as printed.

#### Compare without rerunning

```
themis compare --pdf
themis compare --waf open-appsec,crs-pl1,argus@2026-12-20-first-read --pdf --out results/compare/mine
```

`themis compare` sets the stored runs side by side and never sends a request, so it takes seconds. With no `--waf` it reads `lineup.toml`, the default lineup: Argus, Titan, Hermes, CRS PL1 to PL4, libinjection, then the partner WAFs, each WAF showing its newest run. `--waf` picks the WAFs and their order instead, and `waf@run` pins one run folder. A WAF with no run yet is listed as not run, never an error. It writes `compare.json`, `COMPARE.md`, `compare.html` and, with `--pdf`, `compare.pdf` into `results/compare/`, or `--out`.

The pages hold the TS-1 ranking with its intervals, R against F as a chart, a table of what makes a row unlike the others (another data version or scorer, a set not read, an approximate interval, a degraded run, a flagged speed reading), shaded tables of TPR and FPR per set and R per attack class and location, the WCP as Themis ran it beside the WCP authors' own published table, and speed against CRS PL1. A flagger such as Hermes gets its own table and is never ranked.

**Check:** `results/compare/compare.html` exists and lists your WAF. `themis report --all` does the same thing.

### Step 8. Submit the run

```
themis check
git switch -c open-appsec-critical
git add results/open-appsec/
git commit -m "added the open-appsec critical run"
```

Ask your human before you push. Then:

```
git push -u origin open-appsec-critical
gh pr create --fill
```

Stage only your WAF's folder. Files outside it (`results/index.json`, the leaderboard) are rebuilt on `main` after a merge, so leave any changes to them out of your branch.

**Check:** the pull request is open, and its `verify` check passes. That check re-scores your run from its stored answers and compares the result with your `score.json`.

## What the numbers mean

**The Themis score (TS-1)** is `100 × R / (1 + 10 × F)`.

- **R, attacks stopped,** is read on placed-eval. Each attack sits inside a real browsing request, at one of 7 locations: query, form, cookie, header, user agent, JSON body and path. A placed attack counts as stopped only when the WAF blocks it and lets the same request through without it. R is the average over the 7 locations.
- **F, real requests blocked,** is the share of crawl3-check's real browsing requests the WAF blocks.
- **Reading it:** 100 means every attack stopped and no customer blocked. Blocking 1 customer request in 1,000 costs 1% of the score, 1 in 100 costs 9%, and 1 in 10 costs half.

**The WCP block** sits right under the score in every run that included the WCP. The WAF Comparison Project is open-appsec's public benchmark, which open-appsec publishes results on for many WAFs. Themis runs the half of it Argus's models are developed on and prints balanced accuracy, TPR and FPR with recall per attack class, in two views:

- **Themis view:** the score's rules. Unanswered requests and undeclared rejections count as wrong.
- **WCP view:** answered requests only, with a rejection counted as a pass, the way the WCP counts. Use this view beside the WCP's published table. That table covers the whole WCP, so the two are close relatives, not the same measurement.

**Beside them**, never folded in: TPR, FPR, TNR and balanced accuracy overall and per set, R by location and by attack class, the number of sites with any false alarm, and each set's own breakdowns.

**Intervals** are 95%, from seeded bootstraps that redraw sites and payloads, so the same answers give the same interval on any machine.

**Unanswered and odd answers.** A request still unanswered after one retry counts as the wrong answer: an attack as missed, a real request as blocked. An answer that is neither a pass nor a declared block counts as wrong both ways.

**Flags** on a run or a reading:

| flag | meaning |
|---|---|
| `open` | on every score from data 1. Its sets were public before Themis existed, so any WAF could have been tuned on them. A sealed set, kept out of every repo, will carry the official headline |
| `degraded` | more than 0.1% of placed-eval or crawl3-check went unanswered. The run is kept, with no score, and can't be the WAF's result of record. When it's another set (`complete, wcp-diag degraded`), only that set's numbers are marked and the score stands |
| `as_served` | a speed reading of a WAF that couldn't be held to one CPU core |
| `busy` | a speed reading taken on a busy machine. It never counts |
| `cache_suspected` | a speed reading where the WAF got faster on repeats than the reference did, as if it cached answers. It can't be a headline |

**Speed** is the WAF's browsing latency over CRS PL1's, at p50, mean and p99, in milliseconds and as a ratio. Reports say the p50 ratio as times faster or slower: a ratio of 0.12 reads "8.3x faster than CRS PL1", 1.4 reads "1.4x slower", and within 2% "same as CRS PL1". speed.json and compare.json keep the raw ratio. Milliseconds are only ever compared within one session on one machine; across machines only the ratio travels.

## The sets

| set | requests | what it is | role |
|---|---|---|---|
| placed-eval | 23,894 | attacks from open-appsec's public WAF Comparison Project (the WCP), placed into 1,000 real browsing requests from 340 sites at 7 locations, plus each attack's original request and each carrier alone | R, in the score |
| crawl3-check | 124,984 | real browsing traffic from 446 sites that Argus's models never trained or calibrated on, recorded 2026-11-28 and frozen the next day | F, in the score. Totals only |
| gate | 10,538 | one benign or attack value per request, by attack family. 16 rows hold a byte no HTTP client can send and count as missed for every WAF | beside the score |
| placed-twin | 28,729 | Argus's own test attacks placed into its own crawl, the mirror of placed-eval. It favours Argus's models, and the report says so | beside the score |
| wcp-diag | 541,434 | the half of the WCP that Argus's models are developed on, built on each machine by `themis wcp import`. The other half is sealed | the WCP block, in every run unless `--no-wcp` |
| themis-speed-1 | 3,000 | 2,000 browsing and 1,000 attack requests | speed only |

## When something fails

| symptom | likely cause | what to do |
|---|---|---|
| `cargo install` fails compiling a C library | no C compiler | install the one for your system from step 0, then rerun step 1 |
| `themis wcp import` refuses the Python | it isn't 3.12, or an extra compression library would change the requests' headers | install Python 3.12 and point at it with `--python <path>`, then rerun |
| `themis wcp import` reports a digest or sha256 mismatch | a download was cut short, or the WCP's published files changed | rerun it once; if it still differs, stop and report it. A mismatched copy can't be used |
| `themis fetch` can't reach the release | `gh` isn't signed in, or the account can't read `argus-waf/argus-themis` | `gh auth status`; ask your human for access |
| the benign probe is blocked | the WAF blocks everything from this client, or the block statuses in `WAF.toml` include the origin's 200 | check the WAF's log for why, fix its configuration (rule 2: before any run), rerun step 4 |
| the attack probe is allowed | the WAF is in a detect-only or learning-only mode, or isn't in the path | switch it to its blocking mode, record that in `WAF.toml`, rerun step 4 |
| the nonce doesn't come back | the WAF's upstream isn't Themis's origin, or the WAF serves cached or synthetic answers | fix the upstream address, turn off response caching, rerun step 4 |
| `themis run` stops before sending, saying the WCP isn't built | step 2's `themis wcp import` didn't run or didn't finish | run it, or pass `--no-wcp` if your human chose to leave the WCP out |
| `status: degraded` | the WAF dropped or stalled requests: usually rate limiting, a connection limit, or the WAF running out of resources | check the run's unanswered counts by kind in `report.md`, turn off volume-based features (and record it), give the WAF more resources, then run again with a new label. Keep the degraded run |
| `status: subject_down` | the WAF stopped answering mid-run | bring it back, then run again with a new label |
| `themis speed` refuses a busy machine | something else is using the CPU | close it and retry. Use `--allow-busy` only if your human says so; that reading never counts |
| `built from uncommitted changes` | Themis's own code (crates/, Cargo files) differs from its commit | `git stash` or commit the change, rebuild, rerun. `--allow-dirty` only for a test run your human asked for: it is recorded and flagged, never official |
| `themis check` fails | a file under `results/` was changed by hand, or a required `WAF.toml` field is empty | restore Themis's files with `git checkout`, fill the field, rerun the check |

## Reference

- **Commands:** `themis --help`, and `themis <command> --help` for each command's flags.
- **The results folder:** `results/<waf>/WAF.toml`, then one folder per run holding `run.json` (what ran, how, where and by whom, with the machine's fingerprint), `score.json`, the answers as compact bitsets, the speed reading, and the reports. `results/index.json` and `results/LEADERBOARD.md` are generated from every run, in `lineup.toml`'s order, and `results/compare/` by `themis compare`.
- **Why everything is the way it is:** [docs/DESIGN.md](docs/DESIGN.md).
- **Argus's own models, the CRS references and the look budget:** [docs/RUNBOOK.md](docs/RUNBOOK.md).
