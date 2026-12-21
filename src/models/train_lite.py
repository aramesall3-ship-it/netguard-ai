import joblib
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
from xgboost import XGBClassifier

LITE = [
    "Flow Duration",
    "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean",
    "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean",
    "Flow Bytes/s", "Flow Packets/s", "Flow IAT Mean",
    "FIN Flag Count", "SYN Flag Count", "RST Flag Count",
    "PSH Flag Count", "ACK Flag Count",
]

df = pd.read_parquet("data/clean.parquet")
le = joblib.load("models/label_encoder.joblib")
X = df[LITE]
y = le.transform(df["Label"])

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.3, stratify=y, random_state=42
)

model = XGBClassifier(
    n_estimators=100, max_depth=8, learning_rate=0.1,
    tree_method="hist", n_jobs=2, random_state=42,
)
model.fit(X_train, y_train)
pred = model.predict(X_test)
print(classification_report(y_test, pred, target_names=le.classes_, digits=4))

cm = confusion_matrix(y_test, pred)
b = list(le.classes_).index("BENIGN")
fp = cm[b].sum() - cm[b, b]
print(f"Faux positifs : {fp} sur {cm[b].sum()} (FPR = {fp / cm[b].sum():.4%})")

joblib.dump(model, "models/lite_xgb.joblib")
joblib.dump(LITE, "models/lite_features.joblib")
print("Sauvegardé : models/lite_xgb.joblib")
