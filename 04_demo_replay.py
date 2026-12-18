#!/usr/bin/env python3
"""
Demo mode (no second device needed).

Takes REAL flows from the CIC-IDS2017 CSVs in ./data, runs them through the
trained model (ids_model.joblib) and writes alerts.jsonl / stats.json exactly
like 02_live_ids.py does, so the dashboard comes alive.

NOTE: this is a replay of dataset flows with made-up IP/MAC addresses.
It is NOT live network capture. Say so in your report / video.

Usage:   python 04_demo_replay.py            (Ctrl+C to stop)
         python 04_demo_replay.py --seconds 120
"""
import argparse
import glob
import json
import os
import random
import time
from collections import Counter
from datetime import datetime

import joblib
import numpy as np
import pandas as pd

from features import FEATURES

ALERTS, STATS = "alerts.jsonl", "stats.json"
VICTIM = "192.168.56.20"
ATTACKERS = [("192.168.56.10", "08:00:27:4a:1b:2c"), ("192.168.56.77", "08:00:27:9e:5d:31")]
ATTACK_TYPES = ["PortScan", "DDoS", "DoS Hulk", "SSH-Patator", "FTP-Patator", "DoS slowloris"]


def load_data():
    need = set(FEATURES) | {"Label"}
    frames = []
    for f in sorted(glob.glob("data/*.csv")):
        d = pd.read_csv(f, usecols=lambda c: c.strip() in need, low_memory=False)
        d.columns = d.columns.str.strip()
        frames.append(d)
    if not frames:
        raise SystemExit("No CSV files found in ./data")
    df = pd.concat(frames, ignore_index=True)
    df = df.replace([np.inf, -np.inf], np.nan).dropna()
    return df


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=int, default=0, help="stop after N seconds (0 = until Ctrl+C)")
    ap.add_argument("--threshold", type=float, default=0.80)
    args = ap.parse_args()

    bundle = joblib.load("ids_model.joblib")
    model, scaler, le = bundle["model"], bundle["scaler"], bundle["label_encoder"]
    needs_scaling = bundle["needs_scaling"]
    assert bundle["feature_names"] == FEATURES, "Model and features.py do not match - retrain"

    print("[*] Loading dataset flows (takes a minute)...")
    df = load_data()
    pools = {lab: df[df["Label"] == lab] for lab in ATTACK_TYPES if (df["Label"] == lab).any()}
    benign = df[df["Label"] == "BENIGN"]
    print(f"[+] Ready. Attack pools: {list(pools)}")
    print("[*] Demo running. Open the dashboard:  streamlit run 03_dashboard.py   (Ctrl+C here to stop)")

    for p in (ALERTS,):
        if os.path.exists(p):
            os.remove(p)
    stats = Counter()
    start = time.time()

    try:
        while True:
            if args.seconds and time.time() - start > args.seconds:
                break
            if random.random() < 0.55 and pools:
                true_label = random.choice(list(pools))
                batch = pools[true_label].sample(n=min(len(pools[true_label]), random.randint(20, 150)))
                attacker = random.choice(ATTACKERS)
            else:
                batch = benign.sample(n=200)
                attacker = None

            X = batch[FEATURES].values.astype("float64")
            if needs_scaling:
                X = scaler.transform(X)
            proba = model.predict_proba(X)
            idx = proba.argmax(axis=1)
            conf = proba.max(axis=1)
            labels = le.inverse_transform(np.asarray(model.classes_)[idx])

            stats["flows"] += len(batch)
            groups = {}
            for lab, c, port in zip(labels, conf, batch["Destination Port"].values):
                if lab == "BENIGN" or c < args.threshold:
                    stats["benign"] += 1
                    continue
                stats["attacks"] += 1
                groups.setdefault(lab, []).append((float(c), int(port)))

            for lab, items in groups.items():
                # benign background mistakes are attributed to nobody; skip them
                if attacker is None:
                    continue
                alert = {
                    "time": datetime.now().isoformat(timespec="seconds"),
                    "src_ip": attacker[0],
                    "src_mac": attacker[1],
                    "dst_ip": VICTIM,
                    "dst_port": Counter(p for _, p in items).most_common(1)[0][0],
                    "attack": lab,
                    "confidence": round(float(np.mean([c for c, _ in items])), 3),
                    "count": len(items),
                    "blocked": False,
                }
                with open(ALERTS, "a") as fh:
                    fh.write(json.dumps(alert) + "\n")
                print(f"[ALERT] {alert['attack']:<16} from {alert['src_ip']} flows={alert['count']} "
                      f"conf={alert['confidence']:.2f}")

            with open(STATS + ".tmp", "w") as fh:
                json.dump({"model": bundle["model_name"] + " (demo replay)",
                           "uptime_s": int(time.time() - start),
                           "flows": stats["flows"], "benign": stats["benign"],
                           "attacks": stats["attacks"], "blocked": []}, fh)
            os.replace(STATS + ".tmp", STATS)
            time.sleep(random.uniform(1.5, 3.0))
    except KeyboardInterrupt:
        pass
    print("[*] Demo stopped.")


if __name__ == "__main__":
    main()
