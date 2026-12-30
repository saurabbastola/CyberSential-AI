"""OPTIONAL, EXPERIMENTAL live-traffic monitoring prototype (separate from the offline IDS).

Ethics and scope:
* Only run on networks/interfaces you own or are explicitly authorised to monitor.
  The --i-am-authorized flag is required as an explicit acknowledgement.
* Passive observation only: packets are sniffed with store=False; nothing is
  injected, modified, blocked or scanned.
* Only header metadata is read (addresses, ports, protocol, packet length,
  TCP flags, TCP window, timing). Payload bytes are never inspected or stored,
  so passwords and application content are never captured.

Schema compatibility (important):
The model was trained on CICFlowMeter features computed over complete,
bidirectional flows with CICFlowMeter's timeouts. This prototype computes an
APPROXIMATION of those features with a simple idle timeout. Values will not
match CICFlowMeter exactly, so any classification here is indicative only and
must not be read as validated detection. For production, export flows with
CICFlowMeter itself and feed the CSV to `python -m src.detection`.

Requires: pip install scapy (and root/Administrator + Npcap on Windows).
    sudo python -m live_monitor.live_capture --iface en0 --duration 60 --i-am-authorized --classify
"""
from __future__ import annotations

import argparse
import statistics
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

FLAG_BITS = {"FIN": 0x01, "SYN": 0x02, "RST": 0x04, "PSH": 0x08, "ACK": 0x10}


@dataclass
class Flow:
    first_ts: float
    last_ts: float
    dst_port: int
    fwd_lengths: list[int] = field(default_factory=list)
    bwd_lengths: list[int] = field(default_factory=list)
    fwd_times: list[float] = field(default_factory=list)
    bwd_times: list[float] = field(default_factory=list)
    flags: dict[str, int] = field(default_factory=lambda: dict.fromkeys(FLAG_BITS, 0))
    init_win_fwd: int = -1
    init_win_bwd: int = -1


def _mean(xs):
    return statistics.fmean(xs) if xs else 0.0


def _iat(ts):
    return [b - a for a, b in zip(ts, ts[1:])]


class FlowAggregator:
    """Groups packet metadata into bidirectional flows and emits CIC-style features.

    Pure Python (no scapy) so it can be unit-tested with synthetic packet metadata.
    """

    def __init__(self, idle_timeout: float = 15.0):
        self.idle_timeout = idle_timeout
        self.flows: dict[tuple, Flow] = {}

    def add_packet(self, ts: float, src: str, sport: int, dst: str, dport: int, proto: int,
                   length: int, tcp_flags: int = 0, window: int | None = None) -> None:
        fwd_key, bwd_key = (src, sport, dst, dport, proto), (dst, dport, src, sport, proto)
        if bwd_key in self.flows:
            flow, forward = self.flows[bwd_key], False
        else:
            if fwd_key not in self.flows:
                self.flows[fwd_key] = Flow(first_ts=ts, last_ts=ts, dst_port=dport)
            flow, forward = self.flows[fwd_key], True
        flow.last_ts = ts
        (flow.fwd_lengths if forward else flow.bwd_lengths).append(length)
        (flow.fwd_times if forward else flow.bwd_times).append(ts)
        for name, bit in FLAG_BITS.items():
            if tcp_flags & bit:
                flow.flags[name] += 1
        if window is not None:
            if forward and flow.init_win_fwd == -1:
                flow.init_win_fwd = window
            elif not forward and flow.init_win_bwd == -1:
                flow.init_win_bwd = window

    def pop_expired(self, now: float) -> list[dict]:
        done = [k for k, f in self.flows.items() if now - f.last_ts > self.idle_timeout]
        return [self.features(self.flows.pop(k)) for k in done]

    def pop_all(self) -> list[dict]:
        out = [self.features(f) for f in self.flows.values()]
        self.flows.clear()
        return out

    @staticmethod
    def features(f: Flow) -> dict:
        us = 1e6  # CICFlowMeter reports times in microseconds
        duration = (f.last_ts - f.first_ts) * us
        all_times = sorted(f.fwd_times + f.bwd_times)
        iat = [x * us for x in _iat(all_times)]
        n_pk = len(f.fwd_lengths) + len(f.bwd_lengths)
        n_bytes = sum(f.fwd_lengths) + sum(f.bwd_lengths)
        secs = max(duration / us, 1e-6)
        return {
            "Destination Port": f.dst_port,
            "Flow Duration": duration,
            "Total Fwd Packets": len(f.fwd_lengths),
            "Total Backward Packets": len(f.bwd_lengths),
            "Total Length of Fwd Packets": sum(f.fwd_lengths),
            "Total Length of Bwd Packets": sum(f.bwd_lengths),
            "Fwd Packet Length Max": max(f.fwd_lengths, default=0),
            "Fwd Packet Length Mean": _mean(f.fwd_lengths),
            "Bwd Packet Length Max": max(f.bwd_lengths, default=0),
            "Bwd Packet Length Mean": _mean(f.bwd_lengths),
            "Flow Bytes/s": n_bytes / secs,
            "Flow Packets/s": n_pk / secs,
            "Flow IAT Mean": _mean(iat),
            "Flow IAT Std": statistics.pstdev(iat) if len(iat) > 1 else 0.0,
            "Flow IAT Max": max(iat, default=0.0),
            "Fwd IAT Mean": _mean([x * us for x in _iat(f.fwd_times)]),
            "Bwd IAT Mean": _mean([x * us for x in _iat(f.bwd_times)]),
            "FIN Flag Count": f.flags["FIN"],
            "SYN Flag Count": f.flags["SYN"],
            "RST Flag Count": f.flags["RST"],
            "PSH Flag Count": f.flags["PSH"],
            "ACK Flag Count": f.flags["ACK"],
            "Average Packet Size": n_bytes / n_pk if n_pk else 0.0,
            "Init_Win_bytes_forward": f.init_win_fwd,
            "Init_Win_bytes_backward": f.init_win_bwd,
        }


def run(iface: str, duration: int, bpf: str, classify: bool) -> None:
    try:
        from scapy.all import IP, TCP, UDP, sniff  # type: ignore
    except ImportError:
        raise SystemExit("scapy is not installed: pip install -r requirements-live.txt")

    import pandas as pd
    agg = FlowAggregator()
    detector = None
    if classify:
        from src.detection import IntrusionDetector
        detector = IntrusionDetector()
        print("EXPERIMENTAL: live features approximate CICFlowMeter; predictions are indicative only.")

    def on_packet(pkt):
        if IP not in pkt:
            return
        ip = pkt[IP]
        l4 = pkt[TCP] if TCP in pkt else pkt[UDP] if UDP in pkt else None
        sport, dport = (int(l4.sport), int(l4.dport)) if l4 is not None else (0, 0)
        flags = int(pkt[TCP].flags) if TCP in pkt else 0
        window = int(pkt[TCP].window) if TCP in pkt else None
        # Header metadata only - payload (pkt[...].payload) is never read.
        agg.add_packet(float(pkt.time), ip.src, sport, ip.dst, dport, int(ip.proto), int(ip.len), flags, window)

    def report(flows):
        if not flows:
            return
        df = pd.DataFrame(flows)
        if detector is not None:
            preds = detector.predict(df)
            df = df.join(preds)
            print(df[["Destination Port", "Total Fwd Packets", "Prediction", "Attack_Probability"]].to_string())
        else:
            print(df[["Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets"]].to_string())

    end = time.time() + duration
    print(f"Passively observing {iface} for {duration}s (filter: '{bpf or 'none'}') ...")
    while time.time() < end:
        sniff(iface=iface, filter=bpf or None, prn=on_packet, store=False, timeout=min(5, end - time.time()))
        report(agg.pop_expired(time.time()))
    report(agg.pop_all())


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(description="Passive, authorised-only flow metadata monitor (experimental).")
    p.add_argument("--iface", required=True, help="Network interface to observe, e.g. en0 / eth0")
    p.add_argument("--duration", type=int, default=60, help="Seconds to observe (1-3600)")
    p.add_argument("--filter", default="ip", help="BPF filter, e.g. 'tcp port 80'")
    p.add_argument("--classify", action="store_true", help="Run the trained model on extracted flows")
    p.add_argument("--i-am-authorized", action="store_true",
                   help="Confirm you own or are authorised to monitor this network")
    args = p.parse_args(argv)
    if not args.i_am_authorized:
        p.error("Refusing to run: pass --i-am-authorized to confirm you are allowed to monitor this network.")
    if not 1 <= args.duration <= 3600:
        p.error("--duration must be between 1 and 3600 seconds")
    run(args.iface, args.duration, args.filter, args.classify)


if __name__ == "__main__":
    main()
