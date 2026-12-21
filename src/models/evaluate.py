import joblib
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.model_selection import train_test_split
from sklearn.metrics import confusion_matrix, ConfusionMatrixDisplay

df = pd.read_parquet("data/clean.parquet")
le = joblib.load("models/label_encoder.joblib")
model = joblib.load("models/xgboost.joblib")
X = df.drop(columns="Label")
y = le.transform(df["Label"])

_, X_test, _, y_test = train_test_split(
    X, y, test_size=0.3, stratify=y, random_state=42
)
pred = model.predict(X_test)

cm = confusion_matrix(y_test, pred)
benign = list(le.classes_).index("BENIGN")

# Faux positifs : trafic normal classé comme attaque
fp = cm[benign].sum() - cm[benign, benign]
fpr = fp / cm[benign].sum()
# Faux négatifs : attaque classée comme normale
attacks = cm.sum(axis=1) - cm[:, benign]
fn = cm[:, benign].sum() - cm[benign, benign]
fnr = fn / attacks.sum()

print(f"Faux positifs : {fp} sur {cm[benign].sum()} flux normaux (FPR = {fpr:.4%})")
print(f"Attaques manquées : {fn} sur {attacks.sum()} (FNR = {fnr:.4%})")

fig, ax = plt.subplots(figsize=(7, 6))
ConfusionMatrixDisplay(cm, display_labels=le.classes_).plot(ax=ax, cmap="Blues", values_format="d")
plt.title("NetGuard AI - XGBoost")
plt.tight_layout()
plt.savefig("reports/confusion_matrix.png", dpi=150)

imp = pd.Series(model.feature_importances_, index=X.columns).nlargest(10)
print("\nTop 10 features :")
print(imp)
plt.figure(figsize=(8, 5))
imp[::-1].plot(kind="barh")
plt.title("Top 10 features - XGBoost")
plt.tight_layout()
plt.savefig("reports/feature_importance.png", dpi=150)
print("\nImages : reports/confusion_matrix.png, reports/feature_importance.png")
