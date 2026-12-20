# Design

Why Themis is built the way it is. The numbers themselves are defined in [SCORING.md](SCORING.md), the commands in
[README.md](../README.md) and [RUNBOOK.md](RUNBOOK.md).

## What Themis measures

Themis is the Argus benchmark: one test for Titan (the transformer decider), Hermes (the fast flagger), the Argus
pipeline that chains them, and any outside WAF put in front of Themis's origin. A run gives one accuracy number, the
Themis score TS-1, with the plain TPR, FPR, TNR and BA overall and per set beside it, the WCP's diagnosis half in two
views, and speed beside accuracy rather than folded into it.

Every number carries the label **open**: the sets are public, and our own models were developed on the attack sets. A
sealed set comes later, and only its numbers will drop the label.

## The data: data-1

- **One wire form.** Every set is a parquet file of whole HTTP requests (method, target bytes, headers in order, body)
  with an id, a label and the grouping columns its scorer needs. Themis sends the stored bytes exactly; nothing is
  re-encoded on the way out, so every WAF sees the same requests.
- **Converted once, pinned.** `themis convert` turns the v10 export into data-1 in one deterministic pass, and the
  manifest `sets/data-1.toml` is pinned by sha256 inside the binary. A different manifest is a different data version.
- **Unsendable rows are left out, and counted.** A row no client can send (a control byte in a header, a declared
  length the body never fills) is absent from the file and listed in the manifest with its reason, so no WAF is ever
  charged for a request it could not have received.
- **Classes.** Open sets keep per-row answers in the run folder. A budgeted set (crawl3-check) is read only through the
  look door and keeps aggregates. A sealed set (the WCP's held-out half) is never built here.
- **The WCP is built on each machine.** Its diagnosis half is in every default run, built by `themis wcp import` with
  the WCP's own client and checked by a content digest, so it never ships with data-1.

## Answers and the policy

A WAF's answer to each request is allowed, blocked, rejected (any other status) or unanswered.

- **Declared blocks.** A WAF's manifest lists the statuses it answers on purpose when it stops a request, and whether it
  ever stops one with a reset. Those count as blocks. Everything else that isn't a pass counts **wrong both ways**: a
  missed attack and a false alarm. A strict parser's 400 can never buy recall.
- **Unanswered counts as wrong both ways too**, so denominators never shrink. A set with more than 0.1% of its rows
  unanswered after the repair pass is degraded. When it is placed-eval or crawl3-check the run is degraded, with no
  Themis score. Any other degraded set is marked on its own row and block, and the run stays `complete, <set> degraded`
  with its score: a slow WAF on the WCP's large bodies says nothing about the sets TS-1 reads.
- **The replay never hides a failure.** A request is re-sent in the pass only when the WAF provably never saw it (a
  failed connect, a stale kept-alive connection), then once more in a repair pass after a pause. A declared reset is the
  WAF's answer and is never re-sent. A circuit breaker stops a run whose subject went down instead of filling it with
  failures.
- **No WAF is scored on the harness's own address.** Almost no row carries its own Host, so a row without one is sent
  the manifest's `host`. When the manifest names none and the subject's URL is an IP literal, it goes as `localhost`
  with the port kept. A numeric Host is a request no real site receives, and some WAFs score it on every request (CRS
  rule 920350 adds 3 of the 5 points that block at PL1), which would bend every false alarm and every recall. run.json
  records the Host each stage was sent.

## Roles

- **Decider** (Titan, CRS, outside WAFs): its blocks are final. It gets a Themis score.
- **Flagger** (Hermes): it forwards what it suspects, so its false alarms are there by design. Its rates are flag rates,
  it gets no Themis score, and its card shows what it lets through and what it forwards.
- **Pipeline** (Argus): Hermes then Titan. A request is blocked only when Hermes flags it and Titan blocks it. The
  headline is Argus's.

Each role has its own start-up probe rule, on the same two fixed rows of placed-eval (`placed-eval:carrier:224` and
`placed-eval:native:sqli:200`, picked on 12-20 as the plainest carrier and the shortest native every reference answers
correctly). A decider must allow the carrier and block the attack. A flagger run alone has to answer the carrier and flag
the attack. The pipeline is judged on its combined answer. No subject is exempt.

## Argus live and composed

By default `themis run --waf argus` sends every request through the cascade as it runs: the whole set to Hermes, then
the flagged rows to Titan. The run is recorded as transport `live`, with each stage's answers kept, Hermes's stage-1
answers on every row included. Each stage's declared answers are resolved before the stages combine, so Titan's
declared 414 is a block inside Argus even though Argus declares nothing.

`--composed` sends nothing. It builds Argus from a complete Hermes run and Titan run on the same files with the same
combining rule, and is labelled `composed`. On the same answers the two forms agree exactly, which is checked.

## The look budget

crawl3-check is the only clean false-alarm set: real traffic from 446 sites our models never trained on. Reading it
often would let a model be tuned to it, so our own models get a fixed budget of 16 looks.

- The ledger, `results/ledger.jsonl`, is hash-chained: every line names the previous line's hash, so an edit anywhere
  breaks the chain and `themis check` says so.
- The door writes the look before the set is opened, and the set file cannot be read without the permit it returns.
- One look per subject version. A new look needs a new version.
- The per-row answers stay on the machine that looked, in gitignored `data/budgeted-bits/`. The run keeps aggregates,
  the intervals that needed the rows, and the decision vector's sha256.
- Only the Argus family spends looks. Every other WAF reads crawl3-check as an outside run, which writes no ledger line.

## Intervals

Every rate carries a 95% interval, and no interval is ever zero-width. Rates on clustered rows (placements of one
payload, requests of one site) are resampled by cluster with a seeded bootstrap. The WCP's Themis view resamples
browsing by site and attacks by payload within class, as v10 did, and matches v10's numbers bit for bit on the parity
fixtures. Seeds include the formula's id and version, so a new formula draws new intervals.

## Speed

Speed is measured, never folded into the score. One blocking connection with one request in flight times the subject and
a reference (CRS PL1 by default) on the same requests: an untimed warm-up each, then timed passes interleaved forward
and backward so drift cancels. The quiet gate reads the machine before every pass. A reading is flagged busy, as served
(not held to one core), translated, or cache-suspected (when the subject's later timed passes speed up against its first
more than the reference's do - the first timed pass is the base so a one-off start-up cost, a GPU capturing graphs on
first sight of a shape, is never read as a cache), and a flagged reading can never be a headline.

## The environment

Every run.json and every report records where its numbers were made: CPU and cores, RAM, OS and build, GPUs with driver
and CUDA, the power plan, the quiet gate's reading, the tools' versions, Themis's version and commit, the data
manifest's sha256, each subject manifest's sha256 and facts (model hashes and thresholds), and the time. For Titan the
run also keeps its server's own `/info` record, and refuses a server whose files differ from the ones its manifest pins.

## The results folder

- `results/<waf>/WAF.toml` describes a WAF once, the way it would ship. A changed setting is a new version and a new
  run.
- `results/<waf>/<date>-<label>/` holds run.json, score.json, the per-row answers as compact `.tdec` files, the speed
  reading and the reports, with `files.sha256` sealing every file. `themis check` refuses a folder edited by hand, and
  `themis verify` scores every run again from its stored answers.
- `run`, `speed` and `report` write only inside their run's own folder. `results/index.json` and
  `results/LEADERBOARD.md` are rebuilt by `themis index`, in lineup.toml's order.
- `themis compare` writes `results/compare/` from the stored runs alone - score.json and speed.json, read as stored -
  so a comparison never re-sends a request and never re-scores. lineup.toml fixes the order and each group's color;
  comparability flags name what makes a row unlike the others instead of hiding the row.

## Why Rust

Speed matters twice: Themis must replay hundreds of thousands of requests without being the bottleneck, and its own
timing client must add as little as possible to a reading. The replay reaches well over 100,000 requests a second
against the origin on one machine, and the timing client is a single blocking thread with prebuilt request bytes.
