import sys
import time
import sqlite3
import joblib
import pandas as pd
from scapy.all import sniff, IP, TCP, UDP

ARGS = [a for a in sys.argv[1:] if not a.startswith("-")]
IFACE = ARGS[0] if ARGS else None
VERBOSE = "-v" in sys.argv   # affiche aussi les flux normaux
IDLE_TIMEOUT = 5             # secondes sans paquet : flux terminé
MAX_DURATION = 15            # on évalue aussi les flux longs
CONF_MIN = 0.80              # confiance minimale pour lever une alerte

model = joblib.load("models/lite_xgb.joblib")
FEATURES = joblib.load("models/lite_features.joblib")
le = joblib.load("models/label_encoder.joblib")

db = sqlite3.connect("netguard.db", check_same_thread=False)
db.execute("""CREATE TABLE IF NOT EXISTS alerts (
    ts TEXT, src TEXT, dst TEXT, dport INTEGER, proto TEXT,
    label TEXT, confidence REAL, packets INTEGER)""")
db.commit()

flows = {}
evaluated = 0
alerts_total = 0

def parse(pkt):
    ip = pkt[IP]
    if TCP in pkt:
        l4, proto = pkt[TCP], "TCP"
    elif UDP in pkt:
        l4, proto = pkt[UDP], "UDP"
    else:
        return ip.src, 0, ip.dst, 0, "OTHER", len(ip.payload)
    # taille = charge utile uniquement (comme CICFlowMeter)
    return ip.src, l4.sport, ip.dst, l4.dport, proto, len(l4.payload)

def new_flow(src, dst, dport, proto, now):
    return {"start": now, "last": now, "init": src, "resp": dst,
            "dport": dport, "proto": proto, "fwd": [], "bwd": [], "times": [],
            "flags": {"F": 0, "S": 0, "R": 0, "P": 0, "A": 0}}

def on_packet(pkt):
    if IP not in pkt:
        return
    src, sp, dst, dp, proto, size = parse(pkt)
    a, b = (src, sp), (dst, dp)
    key = (proto,) + ((a, b) if a <= b else (b, a))
    now = float(pkt.time)   # heure réelle de capture
    f = flows.get(key)
    if f is None:
        f = flows[key] = new_flow(src, dst, dp, proto, now)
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
    row = {
        "Flow Duration": dur * 1e6,   # microsecondes, comme CIC-IDS2017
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

def evaluate(f):
    global evaluated, alerts_total
    if len(f["fwd"]) + len(f["bwd"]) < 2:
        return
    X, n = features(f)
    proba = model.predict_proba(X)[0]
    idx = int(proba.argmax())
    label, conf = le.classes_[idx], float(proba[idx])
    evaluated += 1
    is_alert = label != "BENIGN" and conf >= CONF_MIN
    if is_alert:
        alerts_total += 1
        print(f"[ALERTE] {f['init']} -> {f['resp']}:{f['dport']} {f['proto']} "
              f"| {label} ({conf:.0%}) | {n} paquets", flush=True)
        db.execute("INSERT INTO alerts VALUES (?,?,?,?,?,?,?,?)",
                   (time.strftime("%Y-%m-%d %H:%M:%S"), f["init"], f["resp"],
                    f["dport"], f["proto"], label, conf, n))
        db.commit()
    elif VERBOSE:
        print(f"[OK   ] {f['init']} -> {f['resp']}:{f['dport']} {f['proto']} "
              f"| {label} ({conf:.0%}) | {n} paquets", flush=True)

def sweep():
    now = time.time()
    before = evaluated
    for key in list(flows):
        f = flows[key]
        if now - f["last"] > IDLE_TIMEOUT:
            evaluate(f)
            del flows[key]
        elif now - f["start"] > MAX_DURATION:
            evaluate(f)
            f["start"], f["fwd"], f["bwd"], f["times"] = now, [], [], []
            f["flags"] = {k: 0 for k in f["flags"]}
    if evaluated > before:
        print(f"[info] {evaluated} flux analysés, {alerts_total} alertes au total", flush=True)

print(f"NetGuard AI : écoute sur {IFACE or 'interface par défaut'} (Ctrl+C pour arrêter)")
try:
    while True:
        sniff(iface=IFACE, prn=on_packet, store=False, timeout=1)
        sweep()
except KeyboardInterrupt:
    print("\nArrêt.")
