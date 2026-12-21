import sys
import time
import threading
import joblib
import pandas as pd
from scapy.all import AsyncSniffer, IP, TCP

IFACE, LABEL, DURATION = sys.argv[1], sys.argv[2], int(sys.argv[3])
IDLE_TIMEOUT, MAX_DURATION = 5, 15
FEATURES = joblib.load("models/lite_features.joblib")

flows, rows = {}, []
lock = threading.Lock()
pkt_count = 0

def on_packet(pkt):
    global pkt_count
    if IP not in pkt or TCP not in pkt:
        return
    ip, tcp = pkt[IP], pkt[TCP]
    size = len(tcp.payload)
    a, b = (ip.src, tcp.sport), (ip.dst, tcp.dport)
    key = (a, b) if a <= b else (b, a)
    now = float(pkt.time)
    with lock:
        pkt_count += 1
        f = flows.get(key)
        if f is None:
            f = flows[key] = {"start": now, "last": now, "init": ip.src,
                              "fwd": [], "bwd": [], "times": [],
                              "flags": {"F": 0, "S": 0, "R": 0, "P": 0, "A": 0}}
        (f["fwd"] if ip.src == f["init"] else f["bwd"]).append(size)
        f["times"].append(now)
        f["last"] = now
        fl = int(tcp.flags)
        for name, bit in (("F", 0x01), ("S", 0x02), ("R", 0x04), ("P", 0x08), ("A", 0x10)):
            if fl & bit:
                f["flags"][name] += 1

def stats(v):
    return (max(v), min(v), sum(v) / len(v)) if v else (0, 0, 0)

def features(f):
    dur = max(f["last"] - f["start"], 1e-6)
    fmax, fmin, fmean = stats(f["fwd"])
    bmax, bmin, bmean = stats(f["bwd"])
    n = len(f["fwd"]) + len(f["bwd"])
    tot = sum(f["fwd"]) + sum(f["bwd"])
    t = f["times"]
    iat = (t[-1] - t[0]) / (len(t) - 1) if len(t) > 1 else 0
    return {
        "Flow Duration": dur * 1e6,
        "Total Fwd Packets": len(f["fwd"]), "Total Backward Packets": len(f["bwd"]),
        "Total Length of Fwd Packets": sum(f["fwd"]), "Total Length of Bwd Packets": sum(f["bwd"]),
        "Fwd Packet Length Max": fmax, "Fwd Packet Length Min": fmin, "Fwd Packet Length Mean": fmean,
        "Bwd Packet Length Max": bmax, "Bwd Packet Length Min": bmin, "Bwd Packet Length Mean": bmean,
        "Flow Bytes/s": tot / dur, "Flow Packets/s": n / dur, "Flow IAT Mean": iat * 1e6,
        "FIN Flag Count": f["flags"]["F"], "SYN Flag Count": f["flags"]["S"],
        "RST Flag Count": f["flags"]["R"], "PSH Flag Count": f["flags"]["P"],
        "ACK Flag Count": f["flags"]["A"],
    }

def sweep(final=False):
    now = time.time()
    with lock:
        for key in list(flows):
            f = flows[key]
            if final or now - f["last"] > IDLE_TIMEOUT:
                if len(f["fwd"]) + len(f["bwd"]) >= 2:
                    rows.append(features(f))
                del flows[key]
            elif now - f["start"] > MAX_DURATION:
                if len(f["fwd"]) + len(f["bwd"]) >= 2:
                    rows.append(features(f))
                f["start"], f["fwd"], f["bwd"], f["times"] = now, [], [], []
                f["flags"] = {k: 0 for k in f["flags"]}

print(f"Enregistrement '{LABEL}' pendant {DURATION}s sur {IFACE}... lance le trafic depuis Kali.")
sniffer = AsyncSniffer(iface=IFACE, prn=on_packet, store=False,
                       filter="tcp and host 10.0.0.2")
sniffer.start()
t0 = time.time()
last_print = -10
while time.time() - t0 < DURATION:
    time.sleep(1)
    sweep()
    el = int(time.time() - t0)
    if el - last_print >= 10:
        last_print = el
        print(f"  {el}s : {pkt_count} paquets, {len(rows)} flux", flush=True)
time.sleep(IDLE_TIMEOUT + 1)
sniffer.stop()
sweep(final=True)

df = pd.DataFrame(rows)[FEATURES].astype("float32")
df["Label"] = LABEL
out = f"data/own/{LABEL}_{int(time.time())}.csv"
df.to_csv(out, index=False)
print(f"\n{len(df)} flux enregistrés -> {out}")
