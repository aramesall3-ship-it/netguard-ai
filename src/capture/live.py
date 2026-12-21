import sys
import time
import sqlite3
import joblib
import pandas as pd
from scapy.all import sniff, IP, TCP, UDP

IFACE = sys.argv[1] if len(sys.argv) > 1 else None
IDLE_TIMEOUT = 5    # secondes sans paquet : le flux est terminé
MAX_DURATION = 15   # on évalue aussi les flux longs

model = joblib.load("models/lite_xgb.joblib")
FEATURES = joblib.load("models/lite_features.joblib")
le = joblib.load("models/label_encoder.joblib")

db = sqlite3.connect("netguard.db", check_same_thread=False)
db.execute("""CREATE TABLE IF NOT EXISTS alerts (
    ts TEXT, src TEXT, dst TEXT, dport INTEGER, proto TEXT,
    label TEXT, confidence REAL, packets INTEGER)""")
db.commit()

flows = {}

def key_of(pkt):
    ip = pkt[IP]
    if TCP in pkt:
        sp, dp, proto = pkt[TCP].sport, pkt[TCP].dport, "TCP"
    elif UDP in pkt:
        sp, dp, proto = pkt[UDP].sport, pkt[UDP].dport, "UDP"
    else:
        sp, dp, proto = 0, 0, "OTHER"
    a, b = (ip.src, sp), (ip.dst, dp)
    # clé identique pour les deux sens
    return (proto,) + ((a, b) if a <= b else (b, a)), (ip.src, sp)

def new_flow(first_src, dport, proto, now):
    return {"start": now, "last": now, "init": first_src, "dport": dport,
            "proto": proto, "fwd": [], "bwd": [], "times": [],
            "flags": {"F": 0, "S": 0, "R": 0, "P": 0, "A": 0}}

def on_packet(pkt):
    if IP not in pkt:
        return
    now = time.time()
    key, src = key_of(pkt)
    f = flows.get(key)
    if f is None:
        dport = pkt[TCP].dport if TCP in pkt else (pkt[UDP].dport if UDP in pkt else 0)
        f = flows[key] = new_flow(src, dport, key[0], now)
    size = len(pkt)
    (f["fwd"] if src == f["init"] else f["bwd"]).append(size)
    f["times"].append(now)
    f["last"] = now
    if TCP in pkt:
        fl = int(pkt[TCP].flags)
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
    d = dur * 1e6  # CIC-IDS2017 exprime la durée en microsecondes
    row = {
        "Flow Duration": d,
        "Total Fwd Packets": len(f["fwd"]), "Total Backward Packets": len(f["bwd"]),
        "Total Length of Fwd Packets": sum(f["fwd"]), "Total Length of Bwd Packets": sum(f["bwd"]),
        "Fwd Packet Length Max": fmax, "Fwd Packet Length Min": fmin, "Fwd Packet Length Mean": fmean,
        "Bwd Packet Length Max": bmax, "Bwd Packet Length Min": bmin, "Bwd Packet Length Mean": bmean,
        "Flow Bytes/s": tot / dur, "Flow Packets/s": n / dur, "Flow IAT Mean": iat * 1e6,
        "FIN Flag Count": f["flags"]["F"], "SYN Flag Count": f["flags"]["S"],
        "RST Flag Count": f["flags"]["R"], "PSH Flag Count": f["flags"]["P"],
        "ACK Flag Count": f["flags"]["A"],
    }
    return pd.DataFrame([row])[FEATURES].astype("float32"), n

def evaluate(key, f):
    if len(f["fwd"]) + len(f["bwd"]) < 2:
        return
    X, n = features(f)
    proba = model.predict_proba(X)[0]
    idx = int(proba.argmax())
    label = le.classes_[idx]
    tag = "OK   " if label == "BENIGN" else "ALERTE"
    print(f"[{tag}] {key[1][0]} -> {key[2][0]}:{f['dport']} {f['proto']} "
          f"| {label} ({proba[idx]:.0%}) | {n} paquets", flush=True)
    if label != "BENIGN":
        db.execute("INSERT INTO alerts VALUES (?,?,?,?,?,?,?,?)",
                   (time.strftime("%Y-%m-%d %H:%M:%S"), key[1][0], key[2][0],
                    f["dport"], f["proto"], label, float(proba[idx]), n))
        db.commit()

def sweep():
    now = time.time()
    for key in list(flows):
        f = flows[key]
        if now - f["last"] > IDLE_TIMEOUT:
            evaluate(key, f)
            del flows[key]
        elif now - f["start"] > MAX_DURATION:
            evaluate(key, f)
            f["start"], f["fwd"], f["bwd"], f["times"] = now, [], [], []
            f["flags"] = {k: 0 for k in f["flags"]}

print(f"NetGuard AI : écoute sur {IFACE or 'interface par défaut'} (Ctrl+C pour arrêter)")
try:
    while True:
        sniff(iface=IFACE, prn=on_packet, store=False, timeout=1)
        sweep()
except KeyboardInterrupt:
    print("\nArrêt.")
