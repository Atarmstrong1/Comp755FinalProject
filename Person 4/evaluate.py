#!/usr/bin/env python3
"""
Evaluate detector.py and write results to CSV files. Keep this file next to detector.py.

Outputs (in --outdir, default ./eval_out):
  results.csv  one row per run: file, kind, actual, verdict, outcome (TP/FP/FN/TN)
  summary.csv  per-kind detection rates + overall confusion matrix and rates
  sweep.csv    false positive / false negative rate as the miss-rate threshold changes

Usage:
  python evaluate.py mock --runs 20                 # generate fake runs and evaluate
  python evaluate.py files --manifest labels.csv    # evaluate real perf CSVs (one verdict per file)
  python evaluate.py windows --attack-file a1.csv a2.csv --normal-file v1.csv v2.csv --direction low --miss-rate 0.109 --mpki 24.08 --ipc 0.412
                                                    # per-window, uses attack_tf column; accepts several files

labels.csv format (header required):
  file,kind
  run1_normal.csv,normal
  run3_attack.csv,attack
Any kind containing the word "attack" counts as an attack; everything else as legitimate.
"""
import argparse
import csv
import os
import tempfile

from detector import DEFAULTS, classify_window, detect, features, load_csv, mock


def is_attack(kind):
    return "attack" in kind.lower()


def outcome(actual_attack, predicted_attack):
    if actual_attack and predicted_attack:
        return "TP"
    if actual_attack and not predicted_attack:
        return "FN"
    if not actual_attack and predicted_attack:
        return "FP"
    return "TN"


def rate(num, den):
    return round(num / den, 4) if den else ""


def write_csv(path, header, rows):
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)
    print(f"wrote {path}")


def build_manifest_mock(runs, tmpdir):
    items = []
    for kind in ["normal", "attack"]:
        for i in range(runs):
            path = os.path.join(tmpdir, f"{kind}_{i + 1}.csv")
            mock(path, kind)
            items.append((path, kind))
    return items


def read_manifest(path):
    base = os.path.dirname(os.path.abspath(path))
    items = []
    with open(path, newline="") as f:
        for r in csv.DictReader(f):
            p = r["file"] if os.path.isabs(r["file"]) else os.path.join(base, r["file"])
            items.append((p, r["kind"].strip()))
    return items


def load_labeled(path, default_label=None):
    """Read rows plus the per-window attack_tf label (1 = attack running, 0 = not)."""
    out = []
    with open(path, newline="") as f:
        for r in csv.DictReader(f):
            norm = {}
            for k, v in r.items():
                norm.setdefault((k or "").strip().lower(), v)
            try:
                row = {"refs": float(norm["cache_references"]), "miss": float(norm["cache_misses"]),
                       "cyc": float(norm["cycles"]), "ins": float(norm["instructions"])}
                label = int(float(norm["attack_tf"])) if norm.get("attack_tf") not in (None, "") else default_label
            except (ValueError, KeyError, TypeError):
                continue
            if label is None:
                raise SystemExit(f"{path} has no attack_tf column; pass it as --normal-file instead")
            out.append((os.path.basename(path), norm["timestamp"].strip(), label, row))
    return out


def auc(pos, neg):
    """Probability a random attack window scores higher than a random normal one (0.5 = no separation)."""
    if not pos or not neg:
        return ""
    wins = sum((p > n) + 0.5 * (p == n) for p in pos for n in neg)
    return round(wins / (len(pos) * len(neg)), 4)


def run_windows(a):
    os.makedirs(a.outdir, exist_ok=True)
    th = {k: getattr(a, k) for k in DEFAULTS}
    items = []
    for path in a.attack_file:
        items += load_labeled(path)
    for path in a.normal_file:
        items += load_labeled(path, default_label=0)

    rows = []
    for fname, ts, label, r in items:
        f = features(r)
        flagged, _ = classify_window(f, th)
        rows.append([fname, ts, label, round(f["miss_rate"], 4), round(f["mpki"], 2),
                     round(f["ipc"], 4), int(flagged), outcome(bool(label), flagged)])
    write_csv(os.path.join(a.outdir, "window_results.csv"),
              ["file", "timestamp", "attack_tf", "miss_rate", "mpki", "ipc", "flagged", "outcome"], rows)

    c = {k: sum(1 for r in rows if r[7] == k) for k in ["TP", "FP", "FN", "TN"]}
    tp, fp, fn, tn = c["TP"], c["FP"], c["FN"], c["TN"]
    pos = [r for r in rows if r[2] == 1]
    neg = [r for r in rows if r[2] == 0]
    summary = [
        ["attack_windows", len(pos)], ["normal_windows", len(neg)],
        ["TP", tp], ["FP", fp], ["FN", fn], ["TN", tn],
        ["detection_rate_recall", rate(tp, tp + fn)],
        ["false_positive_rate", rate(fp, fp + tn)],
        ["precision", rate(tp, tp + fp)],
        ["accuracy", rate(tp + tn, len(rows))],
        # AUC ~0.5 means the feature cannot tell attack windows from normal ones
        ["auc_miss_rate", auc([r[3] for r in pos], [r[3] for r in neg])],
        ["auc_mpki", auc([r[4] for r in pos], [r[4] for r in neg])],
        ["auc_low_ipc", auc([-r[5] for r in pos], [-r[5] for r in neg])],
        # same features but "attack = LOWER miss rate / MPKI, HIGHER IPC" (direction low)
        ["auc_low_miss_rate", auc([-r[3] for r in pos], [-r[3] for r in neg])],
        ["auc_low_mpki", auc([-r[4] for r in pos], [-r[4] for r in neg])],
        ["auc_high_ipc", auc([r[5] for r in pos], [r[5] for r in neg])],
        ["direction", th["direction"]],
        ["miss_rate_threshold", th["miss_rate"]], ["mpki_threshold", th["mpki"]],
        ["ipc_threshold", th["ipc"]],
    ]
    write_csv(os.path.join(a.outdir, "window_summary.csv"), ["metric", "value"], summary)

    # per-run table: one row per input file, so run-to-run spread is visible
    per_run = []
    for fname in dict.fromkeys(r[0] for r in rows):
        rr = [r for r in rows if r[0] == fname]
        k = {o: sum(1 for r in rr if r[7] == o) for o in ["TP", "FP", "FN", "TN"]}
        per_run.append([fname, len(rr), k["TP"] + k["FN"], k["TP"], k["FP"], k["FN"], k["TN"],
                        rate(k["TP"], k["TP"] + k["FN"]), rate(k["FP"], k["FP"] + k["TN"])])
    write_csv(os.path.join(a.outdir, "per_run_summary.csv"),
              ["file", "windows", "attack_windows", "TP", "FP", "FN", "TN",
               "detection_rate", "false_positive_rate"], per_run)

    # single-feature sweep: flag a window if the feature crosses t (shows each feature's separating power)
    sweep = []
    for name, idx, sign in [("miss_rate", 3, 1), ("mpki", 4, 1), ("low_ipc", 5, -1),
                          ("low_miss_rate", 3, -1), ("low_mpki", 4, -1), ("high_ipc", 5, 1)]:
        vals = [sign * r[idx] for r in rows]
        lo, hi = min(vals), max(vals)
        for i in range(21):
            t = lo + (hi - lo) * i / 20
            cc = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
            for r, v in zip(rows, vals):
                cc[outcome(bool(r[2]), v > t)] += 1
            sweep.append([name, round(sign * t, 4), cc["TP"], cc["FP"], cc["FN"], cc["TN"],
                          rate(cc["TP"], cc["TP"] + cc["FN"]), rate(cc["FP"], cc["FP"] + cc["TN"])])
    write_csv(os.path.join(a.outdir, "window_sweep.csv"),
              ["feature", "threshold", "TP", "FP", "FN", "TN", "detection_rate", "false_positive_rate"], sweep)


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="mode", required=True)
    m = sub.add_parser("mock"); m.add_argument("--runs", type=int, default=20)
    fl = sub.add_parser("files"); fl.add_argument("--manifest", required=True)
    w = sub.add_parser("windows")
    w.add_argument("--attack-file", required=True, nargs="+", help="one or more CSVs with an attack_tf column")
    w.add_argument("--normal-file", nargs="*", default=[], help="zero or more victim-only CSVs (all windows normal)")
    for s in (m, fl, w):
        s.add_argument("--outdir", default="eval_out")
        s.add_argument("--cumulative", action="store_true")
        for name, default in DEFAULTS.items():
            s.add_argument(f"--{name.replace('_', '-')}", type=type(default), default=default)
    a = p.parse_args()
    if a.mode == "windows":
        run_windows(a)
        return

    os.makedirs(a.outdir, exist_ok=True)
    th = {k: getattr(a, k) for k in DEFAULTS}

    if a.mode == "mock":
        tmp = tempfile.mkdtemp()
        items = build_manifest_mock(a.runs, tmp)
    else:
        items = read_manifest(a.manifest)

    # ---- per-run results ----
    data, results = [], []
    for path, kind in items:
        rows = load_csv(path, a.cumulative)
        data.append((kind, rows))
        verdict, alerts, nflag, n = detect(rows, th)
        pred = bool(alerts)
        results.append([os.path.basename(path), kind, is_attack(kind), verdict, nflag, n,
                        outcome(is_attack(kind), pred)])
    write_csv(os.path.join(a.outdir, "results.csv"),
              ["file", "kind", "actual_attack", "verdict", "flagged_windows", "total_windows", "outcome"],
              results)

    # ---- summary ----
    summary = []
    for kind in sorted({r[1] for r in results}):
        rs = [r for r in results if r[1] == kind]
        det = sum(1 for r in rs if r[3] == "ATTACK SUSPECTED")
        label = "attack" if is_attack(kind) else "legitimate"
        summary.append([kind, label, len(rs), det, rate(det, len(rs))])
    write_csv(os.path.join(a.outdir, "summary_by_kind.csv"),
              ["kind", "type", "runs", "flagged_as_attack", "flag_rate"], summary)

    counts = {k: sum(1 for r in results if r[6] == k) for k in ["TP", "FP", "FN", "TN"]}
    tp, fp, fn, tn = counts["TP"], counts["FP"], counts["FN"], counts["TN"]
    overall = [
        ["TP", tp], ["FP", fp], ["FN", fn], ["TN", tn],
        ["false_positive_rate", rate(fp, fp + tn)],
        ["false_negative_rate", rate(fn, fn + tp)],
        ["precision", rate(tp, tp + fp)],
        ["recall", rate(tp, tp + fn)],
        ["accuracy", rate(tp + tn, tp + fp + fn + tn)],
        ["miss_rate_threshold", th["miss_rate"]], ["mpki_threshold", th["mpki"]],
        ["ipc_threshold", th["ipc"]], ["consecutive", th["consecutive"]],
    ]
    write_csv(os.path.join(a.outdir, "summary_overall.csv"), ["metric", "value"], overall)

    # ---- threshold sweep (miss_rate only, others fixed) ----
    sweep = []
    for i in range(2, 15):
        t = round(i * 0.05, 2)
        sth = dict(th, miss_rate=t)
        c = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
        for kind, rows in data:
            _, alerts, _, _ = detect(rows, sth)
            c[outcome(is_attack(kind), bool(alerts))] += 1
        sweep.append([t, c["TP"], c["FP"], c["FN"], c["TN"],
                      rate(c["FP"], c["FP"] + c["TN"]), rate(c["FN"], c["FN"] + c["TP"])])
    write_csv(os.path.join(a.outdir, "sweep.csv"),
              ["miss_rate_threshold", "TP", "FP", "FN", "TN", "false_positive_rate", "false_negative_rate"],
              sweep)


if __name__ == "__main__":
    main()
