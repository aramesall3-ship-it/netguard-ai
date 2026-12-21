import time
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import classification_report, f1_score
from xgboost import XGBClassifier

df = pd.read_parquet("data/clean.parquet")
X = df.drop(columns="Label")
le = LabelEncoder()
y = le.fit_transform(df["Label"])
print("Classes :", list(le.classes_))

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.3, stratify=y, random_state=42
)

models = {
    "random_forest": RandomForestClassifier(
        n_estimators=100, max_depth=20, n_jobs=2,
        class_weight="balanced", random_state=42
    ),
    "xgboost": XGBClassifier(
        n_estimators=100, max_depth=8, learning_rate=0.1,
        tree_method="hist", n_jobs=2, random_state=42
    ),
}

best_name, best_f1 = None, -1
for name, model in models.items():
    print(f"\n=== {name} ===")
    t0 = time.time()
    model.fit(X_train, y_train)
    print(f"Entraînement : {time.time() - t0:.1f}s")

    t0 = time.time()
    pred = model.predict(X_test)
    print(f"Inférence : {time.time() - t0:.2f}s pour {len(X_test)} flux")

    print(classification_report(y_test, pred, target_names=le.classes_, digits=4))
    f1 = f1_score(y_test, pred, average="macro")
    joblib.dump(model, f"models/{name}.joblib")
    if f1 > best_f1:
        best_name, best_f1 = name, f1

joblib.dump(le, "models/label_encoder.joblib")
joblib.dump(list(X.columns), "models/features.joblib")
print(f"\nMeilleur modèle : {best_name} (F1 macro = {best_f1:.4f})")
