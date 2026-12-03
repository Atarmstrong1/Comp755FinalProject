# Cache-Timing Side-Channel Detector

A rule-based detector that reads `perf` counter data collected on the victim and decides whether a
Flush+Reload cache-timing attacker is running alongside it. This README covers the two scripts,
the data format, how to run everything, and the results.

## Files

| File | Purpose |
|---|---|
| `detector.py` | Parses perf CSVs, computes features, classifies samples, calibrates thresholds, generates mock data |
| `evaluate.py` | Scores the detector against labeled data and writes results to CSV files |

Keep both in the same folder (`evaluate.py` imports `detector.py`). Python 3, standard library only (tested with 3.12).

## Terms

- **Sample:** one row of data, meaning one run of the victim under `perf stat`, with the attacker randomly on or off.
- **Baseline sample:** a sample with no attacker running (every sample in a victim-only file, plus the attacker-off samples in an attack file).
- **Attack-active sample:** a sample taken while the attacker was running (`attack_tf = 1`).
- File and flag names such as `window_results.csv` and `evaluate.py windows` use the older word "window". It means the same thing as "sample".

## Input format

Perf output as CSV, one row per sample:

```
timestamp,cache_references,cache_misses,cycles,instructions
```

- Headers are case-insensitive and extra columns are ignored.
- Timestamps can be numbers or date strings (for example `12/01/2026, 22:02:11`).
- Rows that cannot be parsed are skipped. If no rows can be read, the script stops with an error.
- For per-sample scoring, the attack file also needs an `attack_tf` column (`1` = attacker running in that sample, `0` = not).
- If perf wrote running totals instead of per-interval counts, add `--cumulative`.

## Features

Computed per sample:

- **miss_rate** = cache_misses / cache_references
- **MPKI** (misses per 1,000 instructions) = cache_misses / instructions x 1000
- **IPC** (instructions per cycle) = instructions / cycles

## Detection rule

A sample is flagged as an attack only if **all three** conditions hold (this limits false positives).
`detector.py detect` also requires `--consecutive` flagged samples in a row (default 3) before it raises an alert.
`evaluate.py windows` scores each sample on its own, with no "in a row" requirement.

| Direction | Miss rate | MPKI | IPC |
|---|---|---|---|
| `high` (default) | above threshold | above threshold | below threshold |
| `low` | below threshold | below threshold | above threshold |

**Use `--direction low` for the final data.** In the victim's counters, attack-active samples showed *fewer*
misses and *higher* IPC than baseline samples (see Results). The `high` direction was the original assumption
and is kept for comparison. The direction was chosen after comparing the two groups; the threshold values
themselves come from baseline data only.

## Usage

### 1. Calibrate thresholds from a victim-only (baseline) file

```
python3 detector.py calibrate victim.csv
```

Prints baseline mean and standard deviation, and suggested thresholds (mean ± 3 std) for both directions.
Calibrate on victim-only data, not on attack data, so the threshold values are not tuned to the attack.

### 2. Classify a file

```
python3 detector.py detect file.csv --direction low --miss-rate 0.109 --mpki 24.08 --ipc 0.412
```

Prints `NORMAL` or `ATTACK SUSPECTED` with the number of flagged samples.

### 3. Score per sample (main evaluation)

```
python3 evaluate.py windows \
  --attack-file trial1_attack.csv trial2_attack.csv trial3_attack.csv \
  --normal-file trial1_victim.csv trial2_victim.csv trial3_victim.csv \
  --direction low --miss-rate 0.109 --mpki 24.08 --ipc 0.412
```

- Accepts one or more files for each flag. Use a different file name for every trial.
- Samples in attack files are labeled by `attack_tf`. Every sample in a `--normal-file` counts as baseline.
- Output goes to `eval_out/` (change with `--outdir`).

| Output file | Contents |
|---|---|
| `window_results.csv` | One row per sample: label, features, flagged, outcome (TP/FP/FN/TN) |
| `window_summary.csv` | Pooled counts, detection rate, false positive rate, precision, accuracy, AUC per feature |
| `per_run_summary.csv` | One row per input file, to show trial-to-trial spread |
| `window_sweep.csv` | Each feature on its own across 21 thresholds (detection rate vs. false positive rate) |

**AUC** (in `window_summary.csv`) measures how well a single feature separates attack-active from baseline samples:
0.5 means no separation and 1.0 means perfect. Rows named `auc_low_*` and `auc_high_ipc` are for the `low`
direction. The plain `auc_miss_rate` and `auc_mpki` rows measure the `high` direction, so values near 0.0 there
mean the signal runs the other way.

### Other modes

- `python3 evaluate.py files --manifest labels.csv ...` gives one verdict per file. `labels.csv` has columns `file,kind`, and any kind containing "attack" counts as an attack.
- `python3 detector.py mock out.csv --kind normal|attack` and `python3 evaluate.py mock --runs 20` generate synthetic data for testing the code. The mock numbers do not match the real baseline, so never mix them into real results.

## How evaluate.py works

`evaluate.py` does not detect anything itself. It runs the detector from `detector.py` on labeled data,
compares the detector's answers to the truth, and writes the results to CSV files.

### Outcome labels

Every sample (or file) gets one of four labels:

| Label | Meaning |
|---|---|
| TP | Attack-active, and the detector flagged it |
| FN | Attack-active, and the detector missed it |
| FP | Baseline, but the detector flagged it |
| TN | Baseline, and the detector did not flag it |

Detection rate = TP / (TP + FN). False positive rate = FP / (FP + TN). Precision = TP / (TP + FP).
Precision is left blank when nothing was flagged, because the division is undefined.

### Modes

| Mode | What it scores |
|---|---|
| `mock` | Generates fake normal and attack files and evaluates them. Used for testing the code. |
| `files` | One verdict per file, using a `labels.csv` and the detector's "N flagged samples in a row" alert rule. |
| `windows` | Every sample separately, using the `attack_tf` column as truth. This produced the final results. |

### Steps in `windows` mode

1. **Load.** Attack files take each sample's label from `attack_tf`. Every sample in a `--normal-file` is labeled baseline.
2. **Classify.** For each sample it computes miss rate, MPKI, and IPC, then applies the three-condition rule with the thresholds you pass.
3. **Score.** Each sample gets an outcome label, written to `window_results.csv`.
4. **Summarize.** Counts, detection rate, false positive rate, precision, and accuracy go to `window_summary.csv`.
5. **Per trial.** `per_run_summary.csv` repeats the counts for each input file to show trial-to-trial spread.
6. **AUC.** For each feature it asks: if one attack-active sample and one baseline sample are picked at random, how often is the attack-active sample's value higher (ties count as half)? 0.5 means the feature cannot separate the classes, and 1.0 means it separates them perfectly. The `low` features are negated so that "lower during the attack" is scored the same way.
7. **Sweep.** For each feature on its own, it tries 21 thresholds across that feature's observed range (20 equal steps of 5%, endpoints included) and records the detection and false positive rates at each. This gives 6 features x 21 thresholds = 126 rows in `window_sweep.csv`. The 21 is a convenience choice and only affects how finely the curve is drawn. Change `range(21)` and `/ 20` together to adjust it.

### Notes

- The thresholds you pass are used as they are. Nothing is calibrated inside `evaluate.py`.
- Accuracy can mislead when one class is much larger. With 225 baseline and 78 attack-active samples, detection rate and false positive rate are the better numbers.
- The per-trial false positive rate for an attack file counts only that file's attacker-off samples (22 to 26 of them), so it rests on few samples. The pooled rate is the better number.
- Files are grouped by name in the per-trial table, so two trials with the same file name are merged into one row.

## Results

Data: three trials collected by Person 3. Each sample is one run of the victim under `perf stat` with the attacker
randomly on or off (timestamps are about 6 seconds apart). Thresholds were set from trial 1's victim-only file
(51 samples) and applied unchanged to all three trials.

**Thresholds** (`--direction low`): miss rate 0.109, MPKI 24.08, IPC 0.412.

### Median cache-misses per run (attack files)

| Trial | Attacker OFF | Attacker ON | Decrease |
|---|---|---|---|
| 1 | 1,230,214 | 77,241 | 93.7% |
| 2 | 1,271,134 | 67,144 | 94.7% |
| 3 | 1,278,694 | 70,372 | 94.5% |

### Signature (average per sample)

| Trial | Victim-only file: miss rate / MPKI / IPC | Attack-active: miss rate / MPKI / IPC |
|---|---|---|
| 1 | 0.143 / 33.1 / 0.397 | 0.013 / 2.8 / 0.454 |
| 2 | 0.139 / 32.0 / 0.399 | 0.008 / 1.8 / 0.457 |
| 3 | 0.140 / 32.3 / 0.398 | 0.008 / 1.8 / 0.461 |

With the attacker running, the victim shows a much lower miss rate and MPKI and a higher IPC. The victim misses
less, not more, which is the opposite of what flushing alone would suggest. The team's explanation, not tested,
is that each Flush+Reload round ends with a reload that puts the shared line back in the cache, so the victim
finds it there. This is not established: the victim retires only about 40M instructions per run, so much of the
measured misses is process overhead rather than the single shared line.

### Per trial

| Trial | Attack-active samples | Detected | False positives | Detection rate |
|---|---|---|---|---|
| 1 | 30 | 29 | 1 | 96.7% |
| 2 | 24 | 24 | 1 | 100% |
| 3 | 24 | 24 | 0 | 100% |

Victim-only files: 0 false positives in 151 samples.

### Pooled (78 attack-active samples, 225 baseline samples)

The 225 baseline samples are the 151 samples from the victim-only files plus the 74 attacker-off samples
inside the attack files.

| Metric | Value |
|---|---|
| TP / FP / FN / TN | 77 / 2 / 1 / 223 |
| Detection rate | 98.7% |
| False positive rate | 0.9% |
| Precision | 97.5% |
| Accuracy | 99.0% |
| AUC: low miss rate / low MPKI / high IPC | 1.0 / 1.0 / 0.99 |

### Held-out trials (2 and 3 only)

Trial 1's victim-only file is the calibration set, and it is also counted in the pooled baseline, so the pooled
false positive rate is slightly in-sample. Trials 2 and 3 were not used for calibration.

| Metric | Value |
|---|---|
| Detection rate | 100% (48 of 48) |
| False positive rate | 0.7% (1 of 152) |

How the numbers are built:

- **48 attack-active samples:** 24 from trial 2 and 24 from trial 3, all detected.
- **152 baseline samples:** 100 from the two victim-only files (50 + 50) plus 52 attacker-off samples inside the two attack files (26 + 26).
- **1 false positive:** the trial 2 attacker-off sample at 22:41:04. Trial 3 had none.
- **Rate:** 1 / 152 = 0.658%, shown as 0.7%. Per trial, that is 1 of 76 for trial 2 (1.3%) and 0 of 76 for trial 3.

To check it from the output files, add up the `FP` column of `per_run_summary.csv` for the trial 2 and trial 3 rows
(1 + 0 = 1), and divide by `FP + TN` for the same rows (152).

### The three wrong samples

All three are in attack files and only just past a threshold, so they are borderline samples rather than
cases where the signal is absent. A cause has not been determined.

| Trial | Time | Label | Outcome | Values (miss rate / MPKI / IPC) |
|---|---|---|---|---|
| 1 | 22:02:11 | attacker off | False positive | 0.104 / 22.3 / 0.415 |
| 1 | 22:02:17 | attacker on | False negative | 0.072 / 15.1 / 0.388 (IPC just under the 0.412 threshold) |
| 2 | 22:41:04 | attacker off | False positive | 0.107 / 23.8 / 0.416 |
