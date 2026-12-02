# Cache-Timing Side-Channel Detector (Person 4)

A rule-based detector that reads `perf` counter data and decides whether a
Flush+Reload cache-timing attack is running. This README covers the two scripts,
the data format, how to run everything, and the results.

## Files

| File | Purpose |
|---|---|
| `detector.py` | Parses perf CSVs, computes features, classifies windows, calibrates thresholds, generates mock data |
| `evaluate.py` | Scores the detector against labeled data and writes results to CSV files |

Keep both in the same folder (`evaluate.py` imports `detector.py`). Python 3.12, standard library only.

## Input format

Perf output as CSV, one row per sampling window:

```
timestamp,cache_references,cache_misses,cycles,instructions
```

- Headers are case-insensitive and extra columns are ignored.
- Timestamps can be numbers or date strings (for example `12/01/2026, 22:02:11`).
- Rows that cannot be parsed are skipped. If no rows can be read, the script stops with an error.
- For per-window scoring, the attack file also needs an `attack_tf` column (`1` = attack running in that window, `0` = not).
- If perf wrote running totals instead of per-interval counts, add `--cumulative`.

## Features

Computed per window:

- **miss_rate** = cache_misses / cache_references
- **MPKI** = cache misses per 1000 instructions
- **IPC** = instructions / cycles

## Detection rule

A window is flagged as an attack only if **all three** conditions hold (this limits false positives).
An alert needs `--consecutive` flagged windows in a row (default 3) when using `detector.py detect`.

| Direction | Miss rate | MPKI | IPC |
|---|---|---|---|
| `high` (default) | above threshold | above threshold | below threshold |
| `low` | below threshold | below threshold | above threshold |

**Use `--direction low` for the final data.** The attacker-side counters showed *fewer* misses and
*higher* IPC during the attack (see Results). The `high` direction was the original assumption
and is kept for comparison.

## Usage

### 1. Calibrate thresholds from a victim-only (normal) file

```
python3.12 detector.py calibrate victim.csv
```

Prints baseline mean and standard deviation, and suggested thresholds (mean ± 3 std) for both directions.
Calibrate on victim-only data, never on attack data, so the test stays fair.

### 2. Classify a file

```
python3.12 detector.py detect file.csv --direction low --miss-rate 0.109 --mpki 24.08 --ipc 0.412
```

Prints `NORMAL` or `ATTACK SUSPECTED` with the number of flagged windows.

### 3. Score per window (main evaluation)

```
python3.12 evaluate.py windows \
  --attack-file run1_attack.csv run2_attack.csv run3_attack.csv \
  --normal-file run1_victim.csv run2_victim.csv run3_victim.csv \
  --direction low --miss-rate 0.109 --mpki 24.08 --ipc 0.412
```

- Accepts one or more files for each flag. Use a different file name for every run.
- Windows in attack files are labeled by `attack_tf`. Every window in a `--normal-file` counts as normal.
- Output goes to `eval_out/` (change with `--outdir`).

| Output file | Contents |
|---|---|
| `window_results.csv` | One row per window: label, features, flagged, outcome (TP/FP/FN/TN) |
| `window_summary.csv` | Pooled counts, detection rate, false positive rate, precision, accuracy, AUC per feature |
| `per_run_summary.csv` | One row per input file, to show run-to-run spread |
| `window_sweep.csv` | Each feature on its own across 21 thresholds (detection rate vs. false positive rate) |

**AUC** (in `window_summary.csv`) measures how well a single feature separates attack from normal windows:
0.5 means no separation and 1.0 means perfect. Rows named `auc_low_*` and `auc_high_ipc` are for the `low`
direction. The plain `auc_miss_rate` and `auc_mpki` rows measure the `high` direction, so values near 0.0 there
mean the signal runs the other way.

### Other modes

- `python3.12 evaluate.py files --manifest labels.csv ...` gives one verdict per file. `labels.csv` has columns `file,kind`, and any kind containing "attack" counts as an attack.
- `python3.12 detector.py mock out.csv --kind normal|attack` and `python3.12 evaluate.py mock --runs 20` generate synthetic data for testing the code. The mock numbers do not match the real baseline, so never mix them into real results.

## How evaluate.py works

`evaluate.py` does not detect anything itself. It runs the detector from `detector.py` on labeled data,
compares the detector's answers to the truth, and writes the results to CSV files.

### Outcome labels

Every window (or file) gets one of four labels:

| Label | Meaning |
|---|---|
| TP | Attack, and the detector flagged it |
| FN | Attack, and the detector missed it |
| FP | Normal, but the detector flagged it |
| TN | Normal, and the detector did not flag it |

Detection rate = TP / (TP + FN). False positive rate = FP / (FP + TN). Precision = TP / (TP + FP).
Precision is left blank when nothing was flagged, because the division is undefined.

### Modes

| Mode | What it scores |
|---|---|
| `mock` | Generates fake normal and attack files and evaluates them. Used for testing the code. |
| `files` | One verdict per file, using a `labels.csv` and the detector's "N flagged windows in a row" alert rule. |
| `windows` | Every sampling window separately, using the `attack_tf` column as truth. This produced the final results. |

### Steps in `windows` mode

1. **Load.** Attack files take each window's label from `attack_tf`. Every window in a `--normal-file` is labeled normal.
2. **Classify.** For each window it computes miss rate, MPKI, and IPC, then applies the three-condition rule with the thresholds you pass. Each window is scored on its own, with no "N in a row" requirement.
3. **Score.** Each window gets an outcome label, written to `window_results.csv`.
4. **Summarize.** Counts, detection rate, false positive rate, precision, and accuracy go to `window_summary.csv`.
5. **Per run.** `per_run_summary.csv` repeats the counts for each input file to show run-to-run spread.
6. **AUC.** For each feature it asks: if one attack window and one normal window are picked at random, how often is the attack window's value higher (ties count as half)? 0.5 means the feature cannot separate the classes, and 1.0 means it separates them perfectly. The `low` features are negated so that "lower during the attack" is scored the same way.
7. **Sweep.** For each feature on its own, it tries 21 thresholds across that feature's observed range (20 equal steps of 5%, endpoints included) and records the detection and false positive rates at each. This gives 6 features x 21 thresholds = 126 rows in `window_sweep.csv`. The 21 is a convenience choice and only affects how finely the curve is drawn. Change `range(21)` and `/ 20` together to adjust it.

### Notes

- The thresholds you pass are used as they are. Nothing is calibrated inside `evaluate.py`, so the test stays fair as long as the thresholds came from victim-only data.
- Accuracy can mislead when one class is much larger. With 225 normal and 78 attack windows, detection rate and false positive rate are the better numbers.
- The per-run false positive rate for an attack file counts only that file's attack-off windows (22 to 26 of them), so it rests on few windows. The pooled rate is the better number.
- Files are grouped by name in the per-run table, so two runs with the same file name are merged into one row.

## Results

Data: three runs collected by Person 3, sampled about every 6 seconds. Thresholds were set from
run 1's victim file only and applied unchanged to runs 2 and 3.

**Thresholds** (`--direction low`): miss rate 0.109, MPKI 24.08, IPC 0.412.

### Attack signature (average per window)

| Run | Victim: miss rate / MPKI / IPC | Attack on: miss rate / MPKI / IPC |
|---|---|---|
| 1 | 0.143 / 33.1 / 0.397 | 0.013 / 2.8 / 0.454 |
| 2 | 0.139 / 32.0 / 0.399 | 0.008 / 1.8 / 0.457 |
| 3 | 0.140 / 32.3 / 0.398 | 0.008 / 1.8 / 0.461 |

During the attack, windows show a much lower miss rate and MPKI and a higher IPC. This is the opposite of the
original assumption. One plausible explanation, not tested: the attacker's flush-and-reload loop works on only
a few cache lines, so its own accesses mostly hit in cache and retire quickly. Confirm what process perf was attached to.

### Per run

| Run | Attack windows | Detected | False positives | Detection rate |
|---|---|---|---|---|
| 1 | 30 | 29 | 1 | 96.7% |
| 2 | 24 | 24 | 1 | 100% |
| 3 | 24 | 24 | 0 | 100% |

Victim-only files: 0 false positives in 151 windows.

### Pooled (78 attack windows, 225 normal windows)

| Metric | Value |
|---|---|
| TP / FP / FN / TN | 77 / 2 / 1 / 223 |
| Detection rate | 98.7% |
| False positive rate | 0.9% |
| Precision | 97.5% |
| Accuracy | 99.0% |
| AUC: low miss rate / low MPKI / high IPC | 1.0 / 1.0 / 0.99 |

### The three wrong windows

All three are in attack files, next to an attack start or stop, and only just past the thresholds. A 6-second
window can straddle the moment the attack switches on or off, so these look like transition effects rather than
random failures.

| Run | Time | Label | Outcome |
|---|---|---|---|
| 1 | 22:02:11 | attack off | False positive |
| 1 | 22:02:17 | attack on | False negative (IPC 0.388, just under the 0.412 threshold) |
| 2 | 22:41:04 | attack off | False positive (MPKI 23.84 against a 24.08 limit) |
