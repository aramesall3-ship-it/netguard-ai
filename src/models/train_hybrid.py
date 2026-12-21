import glob
import joblib
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
from xgboost import XGBClassifier

LITE = joblib.load("models/lite_features.joblib")
le = joblib.load("models/label_encoder.joblib")

# Tes flux
own = pd.concat([pd.read_csv(f) for f in glob.glob("data/own/*.csv")], ignore_index=True)
own = own.replace([float("inf"), float("-inf")], float("nan")).dropna()
print("Tes flux :\n", own["Label"].value_counts(), "\n")

own_train, own_test = train_test_split(
    own, test_size=0.3, stratify=own["Label"], random_state=42
)

# CIC-IDS2017 : on garde surtout DoS et DDoS, et un échantillon de BENIGN/PortScan
cic = pd.read_parquet("data/clean.parquet")
keep = pd.concat([
    cic[cic["Label"].isin(["DoS", "DDoS"])],
    cic[cic["Label"].isin(["BENIGN", "PortScan"])].sample(frac=0.1, random_state=42),
])

train = pd.concat([keep[LITE + ["Label"]]] + [own_train] * 5, ignore_index=True)
X_train, y_train = train[LITE].astype("float32"), le.transform(train["Label"])
X_test, y_test = own_test[LITE].astype("float32"), le.transform(own_test["Label"])

model = XGBClassifier(n_estimators=100, max_depth=8, learning_rate=0.1,
                      tree_method="hist", n_jobs=2, random_state=42)
model.fit(X_train, y_train)

# Avant/après sur TES flux
old = joblib.load("models/lite_xgb.joblib")
labels = list(range(len(le.classes_)))
for name, m in (("ANCIEN modèle (CIC seul)", old), ("NOUVEAU modèle (hybride)", model)):
    pred = m.predict(X_test)
    print(f"=== {name} sur tes flux de test ===")
    print(classification_report(y_test, pred, labels=labels,
                                target_names=le.classes_, digits=4, zero_division=0))

joblib.dump(model, "models/hybrid_xgb.joblib")
print("Sauvegardé : models/hybrid_xgb.joblib")
