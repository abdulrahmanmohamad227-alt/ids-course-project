#!/usr/bin/env python3
"""
Live ML Network IDS.

Detect mode (default):
    sudo python3 02_live_ids.py --iface enp0s8

Collect mode (record your own labelled flows to retrain with lab traffic):
    sudo python3 02_live_ids.py --iface enp0s8 --collect PortScan \
         --only-src 192.168.56.10 --out own_data/portscan.csv

Use only on networks you own / have permission to test.
"""
import argparse
import ipaddress
import json
import os
import subprocess
import threading
import time
from collections import Counter, defaultdict
from datetime import datetime

import joblib
import numpy as np
import pandas as pd
from scapy.all import sniff

from features import FEATURES, FlowTable

RED, YELLOW, GREEN, RESET = "\033[91m", "\033[93m", "\033[92m", "\033[0m"


def is_special(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return a.is_multicast or a.is_unspecified or ip.endswith(".255")


class IDS:
    def __init__(self, args):
        self.args = args
        self.table = FlowTable(idle_timeout=args.idle_timeout)
        self.ignore = set(args.ignore)
        self.start = time.time()
        self.stats = Counter()
        self.attack_flows = Counter()   # per source IP
        self.blocked = set()
        self.stop = threading.Event()
        self.model_name = "-"
        if not args.collect:
            bundle = joblib.load(args.model)
            self.model = bundle["model"]
            self.model_name = bundle["model_name"]
            self.scaler = bundle["scaler"]
            self.needs_scaling = bundle["needs_scaling"]
            self.le = bundle["label_encoder"]
            assert bundle["feature_names"] == FEATURES, \
                "Model was trained with a different feature list - retrain with features.py"
            print(f"{GREEN}[+] Loaded model: {self.model_name}{RESET}")

    # ---------- main loop ----------
    def run(self):
        threading.Thread(target=self.loop, daemon=True).start()
        mode = f"COLLECT ({self.args.collect})" if self.args.collect else "DETECT"
        print(f"[*] {mode} mode on {self.args.iface or 'default iface'} - Ctrl+C to stop")
        try:
            sniff(iface=self.args.iface, filter="ip and (tcp or udp)",
                  prn=self.table.process, store=False)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop.set()
            self.handle(self.table.expire(time.time(), force=True))
            self.write_stats()

    def loop(self):
        while not self.stop.is_set():
            time.sleep(1)
            self.handle(self.table.expire(time.time()))
            self.write_stats()

    # ---------- flow handling ----------
    def handle(self, flows):
        flows = [f for f in flows
                 if not is_special(f.dst) and f.src not in self.ignore and f.dst not in self.ignore]
        if self.args.only_src:
            flows = [f for f in flows if f.src == self.args.only_src]
        if not flows:
            return
        df = pd.DataFrame([f.features() for f in flows])[FEATURES]
        df = df.replace([np.inf, -np.inf], 0).fillna(0)
        if self.args.collect:
            self.save_rows(df)
        else:
            self.detect(flows, df)

    def save_rows(self, df):
        df = df.copy()
        df["Label"] = self.args.collect
        os.makedirs(os.path.dirname(self.args.out) or ".", exist_ok=True)
        df.to_csv(self.args.out, mode="a", header=not os.path.exists(self.args.out), index=False)
        self.stats["flows"] += len(df)
        print(f"[collect] +{len(df)} flows (total {self.stats['flows']}) -> {self.args.out}")

    def detect(self, flows, df):
        X = df.values.astype("float64")
        if self.needs_scaling:
            X = self.scaler.transform(X)
        proba = self.model.predict_proba(X)
        idx = proba.argmax(axis=1)
        conf = proba.max(axis=1)
        labels = self.le.inverse_transform(np.asarray(self.model.classes_)[idx])

        groups = defaultdict(list)
        for f, lab, c in zip(flows, labels, conf):
            self.stats["flows"] += 1
            if lab == "BENIGN" or c < self.args.threshold:
                self.stats["benign"] += 1
                continue
            self.stats["attacks"] += 1
            groups[(f.src, lab)].append((f, float(c)))

        for (src, lab), items in groups.items():
            self.attack_flows[src] += len(items)
            self.maybe_block(src)
            fl = [f for f, _ in items]
            alert = {
                "time": datetime.now().isoformat(timespec="seconds"),
                "src_ip": src,
                "src_mac": next((f.src_mac for f in fl if f.src_mac), ""),
                "dst_ip": Counter(f.dst for f in fl).most_common(1)[0][0],
                "dst_port": Counter(f.dport for f in fl).most_common(1)[0][0],
                "attack": lab,
                "confidence": round(float(np.mean([c for _, c in items])), 3),
                "count": len(items),
                "blocked": src in self.blocked,
            }
            with open(self.args.alerts, "a") as fh:
                fh.write(json.dumps(alert) + "\n")
            print(f"{RED}[ALERT]{RESET} {alert['time']}  {lab:<18} from {src} "
                  f"({alert['src_mac'] or 'no-mac'}) -> {alert['dst_ip']}:{alert['dst_port']} "
                  f"flows={alert['count']} conf={alert['confidence']:.2f}"
                  f"{'  [BLOCKED]' if alert['blocked'] else ''}")

    def maybe_block(self, src):
        if (not self.args.block or src in self.blocked or src in self.ignore
                or self.attack_flows[src] < self.args.block_after):
            return
        try:
            subprocess.run(["iptables", "-I", "INPUT", "-s", src, "-j", "DROP"], check=True)
            self.blocked.add(src)
            print(f"{YELLOW}[BLOCK]{RESET} iptables DROP added for {src}")
        except Exception as e:
            print(f"[!] could not block {src}: {e}")

    def write_stats(self):
        data = {
            "model": self.model_name,
            "uptime_s": int(time.time() - self.start),
            "flows": self.stats["flows"],
            "benign": self.stats["benign"],
            "attacks": self.stats["attacks"],
            "blocked": sorted(self.blocked),
        }
        tmp = self.args.stats + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(data, fh)
        os.replace(tmp, self.args.stats)


def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument("--iface", help="network interface (see `ip a`), e.g. enp0s8")
    p.add_argument("--model", default="ids_model.joblib")
    p.add_argument("--threshold", type=float, default=0.80, help="min confidence to raise an alert")
    p.add_argument("--alerts", default="alerts.jsonl")
    p.add_argument("--stats", default="stats.json")
    p.add_argument("--idle-timeout", type=float, default=5.0)
    p.add_argument("--ignore", nargs="*", default=[], help="IPs to ignore (gateway, your own admin PC)")
    p.add_argument("--block", action="store_true", help="auto-block attackers with iptables (needs root)")
    p.add_argument("--block-after", type=int, default=30, help="attack flows before blocking an IP")
    p.add_argument("--collect", metavar="LABEL", help="collect mode: save flows with this label")
    p.add_argument("--only-src", help="collect/detect only flows started by this IP")
    p.add_argument("--out", default="own_data/flows.csv", help="CSV output in collect mode")
    return p.parse_args()


if __name__ == "__main__":
    IDS(parse_args()).run()
