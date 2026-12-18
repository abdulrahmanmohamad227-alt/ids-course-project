"""
Flow feature extraction shared by the live IDS and the training notebook.

The feature names match the CIC-IDS2017 CSV columns (after stripping spaces),
so the SAME list is used for training on the dataset and for live detection.
Units follow CICFlowMeter: times in microseconds, rates per second.
"""
import threading
import numpy as np
from scapy.all import IP, TCP, UDP, Ether

FEATURES = [
    "Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean", "Fwd Packet Length Std",
    "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean", "Bwd Packet Length Std",
    "Flow Bytes/s", "Flow Packets/s",
    "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
    "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
    "Fwd PSH Flags", "Fwd Header Length", "Bwd Header Length", "Fwd Packets/s", "Bwd Packets/s",
    "Min Packet Length", "Max Packet Length", "Packet Length Mean", "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count",
    "ACK Flag Count", "URG Flag Count",
    "Down/Up Ratio", "Average Packet Size", "Init_Win_bytes_forward", "Init_Win_bytes_backward",
    "act_data_pkt_fwd", "min_seg_size_forward",
]

_FIN, _SYN, _RST, _PSH, _ACK, _URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20
_BIG = 10 ** 9


def _stat(values):
    """returns mean, std (sample), max, min"""
    a = np.asarray(values, dtype=float)
    if a.size == 0:
        return 0.0, 0.0, 0.0, 0.0
    std = a.std(ddof=1) if a.size > 1 else 0.0
    return float(a.mean()), float(std), float(a.max()), float(a.min())


def _iat(times):
    if len(times) < 2:
        return np.array([])
    return np.maximum(np.diff(times) * 1e6, 0.0)


class Flow:
    def __init__(self, key, src, dst, sport, dport, proto, src_mac):
        self.key, self.src, self.dst = key, src, dst
        self.sport, self.dport, self.proto = sport, dport, proto
        self.src_mac = src_mac
        self.start = self.last = None
        self.closed = False
        self.times, self.f_times, self.b_times = [], [], []
        self.f_len, self.b_len = [], []
        self.f_hdr = self.b_hdr = 0
        self.fwd_psh = 0
        self.init_win_f = self.init_win_b = -1
        self.act_data = 0
        self.min_seg = _BIG
        self.flags = {_FIN: 0, _SYN: 0, _RST: 0, _PSH: 0, _ACK: 0, _URG: 0}

    def add(self, ts, fwd, payload, hdr, flags, win):
        if self.start is None:
            self.start = ts
        self.last = ts
        self.times.append(ts)
        if fwd:
            self.f_times.append(ts)
            self.f_len.append(payload)
            self.f_hdr += hdr
            if flags & _PSH:
                self.fwd_psh += 1
            if self.init_win_f < 0 and win >= 0:
                self.init_win_f = win
            if payload > 0:
                self.act_data += 1
            self.min_seg = min(self.min_seg, hdr)
        else:
            self.b_times.append(ts)
            self.b_len.append(payload)
            self.b_hdr += hdr
            if self.init_win_b < 0 and win >= 0:
                self.init_win_b = win
        for bit in self.flags:
            if flags & bit:
                self.flags[bit] += 1
        if flags & (_FIN | _RST):
            self.closed = True

    def features(self):
        nf, nb = len(self.f_len), len(self.b_len)
        all_len = self.f_len + self.b_len
        dur = max((self.last - self.start) * 1e6, 1.0)  # microseconds
        secs = dur / 1e6
        fm, fs, fx, fn = _stat(self.f_len)
        bm, bs, bx, bn = _stat(self.b_len)
        am, a_std, ax, an = _stat(all_len)
        im, istd, imax, imin = _stat(_iat(self.times))
        fi, bi = _iat(self.f_times), _iat(self.b_times)
        fim, fis, fix, fin_ = _stat(fi)
        bim, bis, bix, bin_ = _stat(bi)
        total_bytes = float(sum(all_len))
        return {
            "Destination Port": self.dport,
            "Flow Duration": dur,
            "Total Fwd Packets": nf,
            "Total Backward Packets": nb,
            "Total Length of Fwd Packets": float(sum(self.f_len)),
            "Total Length of Bwd Packets": float(sum(self.b_len)),
            "Fwd Packet Length Max": fx, "Fwd Packet Length Min": fn,
            "Fwd Packet Length Mean": fm, "Fwd Packet Length Std": fs,
            "Bwd Packet Length Max": bx, "Bwd Packet Length Min": bn,
            "Bwd Packet Length Mean": bm, "Bwd Packet Length Std": bs,
            "Flow Bytes/s": total_bytes / secs,
            "Flow Packets/s": (nf + nb) / secs,
            "Flow IAT Mean": im, "Flow IAT Std": istd, "Flow IAT Max": imax, "Flow IAT Min": imin,
            "Fwd IAT Total": float(fi.sum()) if fi.size else 0.0,
            "Fwd IAT Mean": fim, "Fwd IAT Std": fis, "Fwd IAT Max": fix, "Fwd IAT Min": fin_,
            "Bwd IAT Total": float(bi.sum()) if bi.size else 0.0,
            "Bwd IAT Mean": bim, "Bwd IAT Std": bis, "Bwd IAT Max": bix, "Bwd IAT Min": bin_,
            "Fwd PSH Flags": self.fwd_psh,
            "Fwd Header Length": self.f_hdr, "Bwd Header Length": self.b_hdr,
            "Fwd Packets/s": nf / secs, "Bwd Packets/s": nb / secs,
            "Min Packet Length": an, "Max Packet Length": ax,
            "Packet Length Mean": am, "Packet Length Std": a_std,
            "Packet Length Variance": a_std ** 2,
            "FIN Flag Count": self.flags[_FIN], "SYN Flag Count": self.flags[_SYN],
            "RST Flag Count": self.flags[_RST], "PSH Flag Count": self.flags[_PSH],
            "ACK Flag Count": self.flags[_ACK], "URG Flag Count": self.flags[_URG],
            "Down/Up Ratio": int(nb / nf) if nf else 0,
            "Average Packet Size": total_bytes / max(nf + nb, 1),
            "Init_Win_bytes_forward": self.init_win_f,
            "Init_Win_bytes_backward": self.init_win_b,
            "act_data_pkt_fwd": self.act_data,
            "min_seg_size_forward": 0 if self.min_seg >= _BIG else self.min_seg,
        }


class FlowTable:
    """Groups packets into bidirectional flows and expires them."""

    def __init__(self, idle_timeout=5.0, active_timeout=120.0):
        self.flows = {}
        self.lock = threading.Lock()
        self.idle_timeout = idle_timeout
        self.active_timeout = active_timeout

    def process(self, pkt):
        if IP not in pkt:
            return
        ip = pkt[IP]
        if TCP in pkt:
            l4, proto = pkt[TCP], 6
            hdr, flags, win = (l4.dataofs or 5) * 4, int(l4.flags), int(l4.window)
        elif UDP in pkt:
            l4, proto = pkt[UDP], 17
            hdr, flags, win = 8, 0, -1
        else:
            return
        ip_len = ip.len if ip.len is not None else len(ip)
        payload = max(ip_len - (ip.ihl or 5) * 4 - hdr, 0)  # ignores Ethernet padding
        ts = float(pkt.time)
        a = (ip.src, int(l4.sport), ip.dst, int(l4.dport), proto)
        b = (ip.dst, int(l4.dport), ip.src, int(l4.sport), proto)
        with self.lock:
            flow, fwd = self.flows.get(a), True
            if flow is None:
                flow, fwd = self.flows.get(b), False
            if flow is None:
                mac = pkt[Ether].src if Ether in pkt else ""
                flow = Flow(a, ip.src, ip.dst, int(l4.sport), int(l4.dport), proto, mac)
                self.flows[a] = flow
                fwd = True
            flow.add(ts, fwd, payload, hdr, flags, win)

    def expire(self, now, force=False):
        done = []
        with self.lock:
            for key, f in list(self.flows.items()):
                idle = now - f.last
                if (force or idle > self.idle_timeout
                        or (now - f.start) > self.active_timeout
                        or (f.closed and idle > 1.0)):
                    done.append(f)
                    del self.flows[key]
        return done
