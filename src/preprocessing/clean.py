from pathlib import Path
import numpy as np
import pandas as pd

DATA = Path("data/MachineLearningCVE")
FILES = [
    "Wednesday-workingHours.pcap_ISCX.csv",                    
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",    
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",        
]

def simplify_label(label: str) -> str:
    label = label.strip()
    if label.startswith("DoS") or label == "Heartbleed":
        return "DoS"
    return label  # BENIGN, PortScan, DDoS

frames = []
for name in FILES:
    df = pd.read_csv(DATA / name)
    df.columns = df.columns.str.strip()
    labels = df["Label"].map(simplify_label)
    X = df.drop(columns="Label").replace([np.inf, -np.inf], np.nan).astype("float32")
    X["Label"] = labels
    print(f"{name}: {X.shape}")
    frames.append(X)

df = pd.concat(frames, ignore_index=True)
print("\nTotal brut :", df.shape)

df = df.dropna()
print("Après suppression NaN/inf :", df.shape)

df = df.drop_duplicates()
print("Après suppression doublons :", df.shape)

print("\nRépartition des classes :")
print(df["Label"].value_counts())

df.to_parquet("data/clean.parquet", index=False)
print("\nSauvegardé : data/clean.parquet")
