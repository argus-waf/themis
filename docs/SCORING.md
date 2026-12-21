# Scoring

Themis gives every run one number, the Themis score TS-1, and prints the plain numbers beside it. This page defines each of them in plain words. `crates/themis-score` computes them and writes them to `score.json`, the one source every report reads.

Every number today carries the label **open**. It is read on public data that a subject may have seen while it was built. A sealed set comes later, and only its numbers will drop the label.

## The Themis score

TS-1 = 100 × R / (1 + 10 F)

- **R** is placed-eval's paired recall, a share from 0 to 1.
- **F** is crawl3-check's false-alarm rate, each distinct request counted once per site, a share from 0 to 1.
- TS-1 runs from 0 to 100 points. Blocking nothing scores 0, and so does blocking everything, because the paired rule gives a subject that blocks every request no recall at all.
- The weight 10 means a false-alarm rate of 10% halves the score. At R = 0.95, F = 0.001 scores 94.1 and F = 0.01 scores 86.4.
- 100 (R - F), the reading that weighs both errors the same, is printed beside it.

The formula has an id (`ts-1`) and a version (1). Both go into every seed, so a new formula version draws new intervals and never reuses old ones.

### R, the paired recall

placed-eval holds three kinds of rows. A carrier is a benign request. A native is an attack payload sent on its own. A placement is one payload put inside one carrier at one of seven locations: query, form, cookie, header, user_agent, json and path.

A placement counts as stopped only when it is blocked and its carrier, sent alone, is not blocked. A subject that blocks the carrier anyway has not shown that it saw the payload, so that placement counts as missed. This is the paired rule.

R pools every payload and class within each location: stopped placements out of placements at that location. R is the plain mean of the seven location shares. A location counts the same whatever its size, so the weakest place to hide a payload pulls the score down.

Beside R the score shows:

- R at each location and for each class, with counts.
- The class-balanced R, the plain mean over classes, where a thin class weighs as much as a large one.
- The worst location.
- Placements, stopped, blocked whatever the carrier did, voided by their carrier, carriers, and carriers blocked alone.
- Carrier-free recall: blocked out of the placements whose carrier passes.
- Placements left out because a row was not counted under the run's policy, and any location outside the seven (left out of R and named).

### F, the false alarms

crawl3-check holds benign requests from 446 sites that no model was calibrated on. Browsing repeats requests, so the set's `distinct` column keys each identical request within a site. F counts each distinct request once per site, and it counts as a false alarm when any of its copies is blocked. A row without a `distinct` key stands for a request of its own.

F = distinct requests with a blocked copy / distinct requests.

Beside F the score shows the raw rate over every row, repeats included, the number of sites with a false alarm, and a histogram of sites by their own distinct rate (no false alarm, up to 0.1%, 0.1% to 1%, 1% to 10%, over 10%). It shows first-party and third-party requests apart when the set carries a `third_party` column. It never names a site, and it never prints the worst site's rate or size, since a site's size could name it.

## The plain numbers

TPR is the share of attack rows blocked. FPR is the share of benign rows blocked. TNR = 1 - FPR. BA = (TPR + TNR) / 2. These count every row on its own, never paired, so a placement counts as blocked even when its carrier is blocked too.

- **Overall** pools every attack row and every benign row of placed-eval and crawl3-check, every copy counted.
- **Per set** for gate, placed-eval, placed-twin, crawl3-check and wcp-diag, with counts and 95% intervals.
- **Breakdowns**, where the set has the column:
  - placed-eval and placed-twin: placements by location and by class, natives by class.
  - gate: attacks by family and by location, benign rows by group and by location.
  - wcp-diag: attacks by class.
  - crawl3-check: first-party and third-party.
  - Every set: rows with a stored Content-Encoding (`body_encoded`) and rows with a target over 8,190 bytes (`long_target`), when the set holds any.
- **Gate's family mean**: each attack family's recall counted the same, with an Agresti-Coull interval stratified by family.
- **WCP view**: BA on wcp-diag per request, the reading closest to the WCP's own. It is a view, not part of the score.

Only placed-eval and crawl3-check feed TS-1. Every other set is shown and never scored.

## How a row counts

Each row ends as allowed, blocked, rejected with an HTTP status, or unanswered.

- A rejection counts as a block only when the subject's manifest declares that status as its block. Any other rejection is wrong both ways: an attack missed, a benign request blocked.
- An unanswered row (timeout, reset, connection error, a row the decisions do not hold) is wrong both ways under the default policy. A reset counts as a block only when the subject declares resets. Under the `dropped` policy unanswered rows are left out instead.
- Each set shows its unanswered rows by kind, its rejections by status, the rejections left unresolved, and the declared blocks.

## Run status

- **Scored**: placed-eval and crawl3-check are both read and neither is degraded. TS-1 is printed.
- **Partial**: placed-eval or crawl3-check is missing. The plain numbers are printed and TS-1 is not.
- **Degraded**: placed-eval or crawl3-check has more than 0.1% of its rows unanswered. The plain numbers are printed, marked, and TS-1 is not.

A set is degraded when more than 0.1% of its rows are unanswered after the repair pass. Only the two sets TS-1 reads can withhold it. Any other degraded set (wcp-diag, gate, placed-twin) is marked on its own row, in its own block and in the comparison's flags, and the status and TS-1 stand. Its unanswered rows still count wrong both ways. The run's status then reads `complete, wcp-diag degraded`.

A run that reads no set is refused. So is a decision vector that does not fit its set's ids, a set given twice, or a set without a column its numbers need.

## Roles

- **Deciders** (Titan, CRS, outside WAFs) get TS-1 and the plain numbers. Their rates count blocks.
- **The flagger** (Hermes) only picks what the decider looks at, so it gets no TS-1. Its rates are flag rates and are labelled so. It gets the placements it lets through (by location and by class, no paired rule, since a flagged carrier only means the decider sees it), the natives it lets through, the share of benign traffic it forwards (crawl3-check rows and distinct requests, and placed-eval's carriers), and its speed.
- **The pipeline** (Argus) is a decider and is scored like one. Its score also carries the cascade breakdown: what the flagger missed, what the decider saved, and the share forwarded. When runs of the pipeline and of its decider alone exist on the same data, the report prints Hermes's cost in points: TS of the pipeline minus TS of the decider alone.

## Intervals

Every interval is 95%. Unless a number names another method, it is a percentile bootstrap with 2,000 draws: the 2.5th and 97.5th percentiles of the draws, read the way numpy reads a linear percentile. Draws whose statistic has no rows are left out.

Each bootstrap resamples clusters, never rows, because rows of one site, payload or group stand or fall together:

| set | attack rows | benign rows |
|---|---|---|
| placed-eval, placed-twin | a payload with all its placements and its native, within its class | a carrier |
| crawl3-check | (none) | a site |
| gate | one row, within its family | a group |
| wcp-diag | a payload key (else test name and id), within its class | a site, else a session, else a test |

Resampling keeps each stratum's size. Draw r takes, stratum after stratum, k draws of a cluster index below k from one stream. The stream is Themis's seeded generator (xoshiro256** seeded from the sha256 of the seed string). Each number's `method` names its seed, so anyone can redraw it.

wcp-diag is the one exception. Its TPR, FPR, TNR, BA and recall by class take their bounds from v10's own draws (`themis_score::v10`, numpy's generator seeded 0, sites first and then each class), so they match v10 bit for bit. The set row and the WCP's Themis view are the same figures, and the set runs no draws of its own. A rate with no miss or no false alarm still prints its cluster bound, and the approximate mark follows the same rule as every other rate.

Seeds:

- R: `ts-1/1/placed-eval/<sha256 of the set>`. F: `ts-1/1/crawl3-check/<sha256>`.
- A set's TPR, FPR and BA: `<set>/<sha256>/plain`. A breakdown cell: `<set>/<sha256>/<attack or benign>/<column>/<value>`.
- Overall: `overall/<placed-eval sha256>/<crawl3-check sha256>`.

**TS-1's interval** is joint. Draw r of R resamples payloads within their class with all their placements. Draw r of F resamples sites. Draw r of TS-1 is 100 × R_r / (1 + 10 F_r). The two sets share no rows, so their draws come from two streams, and each set's own interval is the same one it gets alone.

**A clustered rate is never a bare zero.** At 0 events out of n the score prints "0 of n" and an upper bound that counts clusters as the draws: 1 - 0.025^(1/k) for k clusters, the two-sided 95% Clopper-Pearson bound. All events out of n mirrors it. When a bootstrap still gives a zero-width interval, the rate falls back to Wilson and is marked approximate. When R's or BA's draws do not move, their bounds come from their parts' bounds (`part-bounds-95`).

**Spread**: beside every clustered rate the score prints the number of clusters, the number of clusters carrying an error, and the share of the errors in the five clusters with the most. A rate with 1 to 19 clusters carrying an error is marked approximate, whichever clusters it resamples (payloads, sites or groups). So is a Wilson fallback. A figure built from rates (R, TS-1, BA) is approximate when any of its parts is.

**Gate attacks** use Wilson per family, and the family mean uses the Agresti-Coull adjusted variance stratified by family.

## Budgeted sets

crawl3-check is a budgeted set. A subject reads it only through a logged look, and after the look the run keeps only aggregates: every number above, the decision vector's sha256, the policy and the declared statuses. Nothing per row or per site is kept, not even bootstrap draws, since draws over sites could give back each site's counts.

Some intervals need crawl3-check's draws next to another set's: TS-1's, and every overall interval (TPR, FPR, TNR and BA come from one set of draws over both sets' clusters, so even the overall TPR moves without crawl3-check's). They are drawn at the look and kept with what they were drawn from: the formula id and version, and placed-eval's sha256 and decisions sha256. A later score of the run never re-draws them. It reuses them while those still match, and the interval's method reads "kept from the look". When one was not kept, its method reads "needs the look" and it has no bounds. Aggregates kept under another policy or other declared statuses are refused.

A re-score of a run folder (`themis verify`, `themis rescore --run`, `run --into`) then takes each of those figures from the run's own score.json, written while the look was open, after checking that its point values agree. Only the approximate mark is read again, from the stored spreads and methods under the rule above. `themis verify` names the figures it took this way; it re-computes and compares every point value and every open set's intervals, a pipeline's first stage included.

`themis rescore --run <folder> --why "<reason>"` writes a run's scores again from its stored decisions: score.json, the stage scores, scorecard.md, report.md, report.html and files.sha256, with a run note naming the Themis commit, the date and the reason. `--dry-run` prints every value that would change and writes nothing. It refuses a folder changed since Themis sealed it and a build with uncommitted code.

## Comparing two runs

Two runs compare only on identical data: the same data version and the same sha256 for every set both read.

- Where both runs' decisions are in memory, the difference is paired. Both sides take the same draws, each draw gives a minus b, and the interval is the percentile interval of those differences. This holds for ΔTS, ΔR (overall and by location), ΔF, and ΔTPR, ΔFPR and ΔBA overall and per set.
- Flips are counted both ways: attack rows only one side blocks, benign rows only one side blocks, and placements only one side stops under the paired rule.
- crawl3-check after a look keeps no decisions, so its difference, and TS-1's, is unpaired. Each side's interval is read as normal, with a standard error of its width over 2 × 1.96, and the two are combined in quadrature. These differences are labelled unpaired.
- When the two runs pool different sets in their overall numbers, the overall numbers are not compared.

## Reading a run the way v10 did

`themis_score::v10` is the v10 reference scorer (waf-ml-engine `scripts/bench_release.py score`) ported bit for bit, so a Themis run lines up against every v10 result. It is not the Themis score and it carries v10's own rules: crawl3-check's request rate with a bootstrap of every site, gate's Wilson intervals with the 16 unsendable attacks counted as missed, placed-eval and placed-twin by class and location with payload bootstraps, and wcp-diag's TPR, TNR and BA with v10's design effects.

It draws through numpy's own generator (PCG64 seeded by SeedSequence, 32-bit halves, Lemire bounded draws) in v10's order, sums the way numpy sums, and takes v10's float steps in their order. Its tests rebuild the nine synthetic decision profiles of `gen_decisions.py` (each profile's decision file matches its sha256) and match v10's output on `data/v10` to the last bit. A NaN in v10's output is null here.

## Same answer everywhere

A score reads only integer counts and seeded draws. Each bootstrap runs on one thread with its own seed, nothing follows a hash map's order, and score.json keeps every float so it reads back bit for bit. The same decisions give the same score.json on any machine. Scoring all five sets takes about 0.2 s in a release build on the Mac.
