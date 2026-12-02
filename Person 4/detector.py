#!/usr/bin/env python3
"""
Rule-based cache side-channel detector (Person 4).

Input CSV (from perf):  Timestamp,cache_references,cache_misses,cycles,instructions

Usage:
  python detector.py mock normal.csv --kind normal
  python detector.py mock attack.csv --kind attack
  python detector.py calibrate normal.csv            # prints suggested thresholds
  python detector.py detect attack.csv               # default thresholds
  python detector.py detect attack.csv --miss-rate 0.4 --mpki 15 --consecutive 3
  python detector.py detect run.csv --cumulative     # if perf counters are running totals
"""
import argparse
import csv
import random
import statistics as st

FIELDS = ["Timestamp", "cache_references", "cache_misses", "cycles", "instructions"]


# ---------- parsing ----------
def load_csv(path, cumulative=False):
    rows = []
    with open(path, newline="") as f:
        for r in csv.DictReader(f):
            norm = {}
            for k, v in r.items():  # case-insensitive headers; first match wins, so a
                norm.setdefault((k or "").strip().lower(), v)  # side table's "Cycles" can't clobber "cycles"
            r = norm
            try:
                ts = r["timestamp"].strip()
                try:
                    ts = float(ts)
                except ValueError:
                    pass  # keep date strings like "11/30/2026, 14:12:39" as text
                rows.append({
                    "t": ts,
                    "refs": float(r["cache_references"]),
                    "miss": float(r["cache_misses"]),
                    "cyc": float(r["cycles"]),
                    "ins": float(r["instructions"]),
                })
            except (ValueError, KeyError, TypeError, AttributeError):
                continue  # skip malformed rows; extra columns (AVG/MAX/MIN) are ignored
    if not rows:
        raise SystemExit(f"No valid rows read from {path}. Check the header: "
                         "timestamp,cache_references,cache_misses,cycles,instructions")
    if cumulative:  # convert running totals to per-interval deltas
        out = []
        for a, b in zip(rows, rows[1:]):
            out.append({k: (b[k] - a[k] if k != "t" else b[k]) for k in b})
        rows = out
    return rows


def features(row):
    refs, miss, cyc, ins = row["refs"], row["miss"], row["cyc"], row["ins"]
    return {
        "miss_rate": miss / refs if refs > 0 else 0.0,           # misses / references
        "mpki": miss / (ins / 1000) if ins > 0 else 0.0,         # misses per 1000 instr
        "ipc": ins / cyc if cyc > 0 else 0.0,                    # instructions per cycle
        "refs_per_kcyc": refs / (cyc / 1000) if cyc > 0 else 0.0,  # cache access intensity
    }


# ---------- detection ----------
DEFAULTS = {"miss_rate": 0.35, "mpki": 10.0, "ipc": 0.8, "consecutive": 3, "direction": "high"}


def classify_window(f, th):
    """direction="high": attack = HIGH miss rate, HIGH MPKI, LOW IPC (what a victim-side
    Flush+Reload was expected to look like).
    direction="low":  attack = LOW miss rate, LOW MPKI, HIGHER IPC (what the attacker-side
    counters actually showed in the round-4 data: a tight flush/reload loop over few lines).
    All three conditions must hold, which limits false positives."""
    reasons = []
    if th.get("direction", "high") == "low":
        if f["miss_rate"] < th["miss_rate"]:
            reasons.append(f"miss_rate {f['miss_rate']:.3f} < {th['miss_rate']}")
        if f["mpki"] < th["mpki"]:
            reasons.append(f"mpki {f['mpki']:.1f} < {th['mpki']}")
        if f["ipc"] > th["ipc"]:
            reasons.append(f"ipc {f['ipc']:.3f} > {th['ipc']}")
    else:
        if f["miss_rate"] > th["miss_rate"]:
            reasons.append(f"miss_rate {f['miss_rate']:.2f} > {th['miss_rate']}")
        if f["mpki"] > th["mpki"]:
            reasons.append(f"mpki {f['mpki']:.1f} > {th['mpki']}")
        if f["ipc"] < th["ipc"]:
            reasons.append(f"ipc {f['ipc']:.2f} < {th['ipc']}")
    return len(reasons) == 3, reasons


def detect(rows, th):
    streak, alerts, flagged_windows = 0, [], 0
    for r in rows:
        f = features(r)
        flagged, reasons = classify_window(f, th)
        flagged_windows += flagged
        streak = streak + 1 if flagged else 0
        if streak == th["consecutive"]:  # alert once per streak
            alerts.append((r["t"], reasons))
    verdict = "ATTACK SUSPECTED" if alerts else "NORMAL"
    return verdict, alerts, flagged_windows, len(rows)


# ---------- calibration ----------
def calibrate(rows, k=3.0):
    fs = [features(r) for r in rows]
    def stat(key):
        v = [f[key] for f in fs]
        return st.mean(v), (st.pstdev(v) if len(v) > 1 else 0.0)
    mr_m, mr_s = stat("miss_rate")
    mp_m, mp_s = stat("mpki")
    ip_m, ip_s = stat("ipc")
    print("Baseline stats (mean, std):")
    print(f"  miss_rate {mr_m:.3f} {mr_s:.3f} | mpki {mp_m:.2f} {mp_s:.2f} | ipc {ip_m:.2f} {ip_s:.2f}")
    print(f"Suggested thresholds (mean +/- {k} std):")
    print("  direction high (attack = more misses, lower IPC):")
    print(f"  --miss-rate {mr_m + k*mr_s:.3f} --mpki {mp_m + k*mp_s:.2f} --ipc {max(ip_m - k*ip_s, 0):.3f}")
    print("  direction low (attack = fewer misses, higher IPC):")
    print(f"  --direction low --miss-rate {max(mr_m - k*mr_s, 0):.3f} --mpki {max(mp_m - k*mp_s, 0):.2f} --ipc {ip_m + k*ip_s:.3f}")


# ---------- mock data ----------
def mock(path, kind, n=60):
    # (miss_rate mean, instructions per window, IPC mean)
    profiles = {
        "normal": (0.08, 2.0e8, 1.6),
        "attack": (0.55, 1.2e8, 0.5),   # flush+reload: lots of misses, low IPC
    }
    mr, ins_mean, ipc = profiles[kind]
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(FIELDS)
        for i in range(n):
            ins = max(1e6, random.gauss(ins_mean, ins_mean * 0.1))
            cyc = ins / max(0.1, random.gauss(ipc, 0.08))
            refs = ins * random.uniform(0.02, 0.05)
            miss = refs * min(1.0, max(0.0, random.gauss(mr, 0.04)))
            w.writerow([f"{i * 0.1:.1f}", int(refs), int(miss), int(cyc), int(ins)])
    print(f"wrote {path} ({kind}, {n} rows)")


# ---------- CLI ----------
def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)

    m = sub.add_parser("mock"); m.add_argument("out"); m.add_argument("--kind", choices=["normal", "attack"], default="normal")
    c = sub.add_parser("calibrate"); c.add_argument("csv"); c.add_argument("--cumulative", action="store_true")
    d = sub.add_parser("detect"); d.add_argument("csv"); d.add_argument("--cumulative", action="store_true")
    for name, default in DEFAULTS.items():
        d.add_argument(f"--{name.replace('_', '-')}", type=type(default), default=default)

    a = p.parse_args()
    if a.cmd == "mock":
        mock(a.out, a.kind)
    elif a.cmd == "calibrate":
        calibrate(load_csv(a.csv, a.cumulative))
    else:
        th = {k: getattr(a, k) for k in DEFAULTS}
        verdict, alerts, nflag, n = detect(load_csv(a.csv, a.cumulative), th)
        print(f"{verdict}  ({nflag}/{n} windows flagged)")
        for t, reasons in alerts:
            print(f"  alert at t={t}: " + "; ".join(reasons))


if __name__ == "__main__":
    main()
