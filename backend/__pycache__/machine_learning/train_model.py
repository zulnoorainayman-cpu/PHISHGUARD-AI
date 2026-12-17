"""Train PHISHGUARD AI's URL-risk Random Forest using the PhiUSIIL CSV."""
from pathlib import Path
import argparse
import json
import time
import pandas as pd
import sklearn
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
)

ROOT = Path(__file__).resolve().parent.parent
MODEL_DIR = ROOT / "machine_learning" / "models"
RESULTS_DIR = ROOT / "machine_learning" / "results"
FEATURES = [
    "URLLength", "DomainLength", "IsDomainIP", "TLDLength", "NoOfSubDomain",
    "NoOfEqualsInURL", "NoOfQMarkInURL", "NoOfAmpersandInURL", "IsHTTPS",
    "NoOfDigitsInURL",
]

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("csv_path", help="Path to PhiUSIIL_Phishing_URL_Dataset.csv")
    args = parser.parse_args()
    csv_path = Path(args.csv_path).expanduser()
    if not csv_path.is_file():
        raise SystemExit(f"Dataset not found: {csv_path}")

    columns = ["URL", "URLLength", "DomainLength", "IsDomainIP", "TLDLength",
               "NoOfSubDomain", "NoOfEqualsInURL", "NoOfQMarkInURL",
               "NoOfAmpersandInURL", "IsHTTPS", "NoOfDegitsInURL", "label"]
    data = pd.read_csv(csv_path, usecols=columns)
    # PhiUSIIL spells "Digits" as "Degits" in this column.
    data = data.rename(columns={"NoOfDegitsInURL": "NoOfDigitsInURL"})
    data = data.dropna(subset=["URL", "label"])
    y = pd.to_numeric(data["label"], errors="coerce")
    valid = y.isin([0, 1])
    data, y = data.loc[valid], y.loc[valid].astype(int)
    X = data[FEATURES].apply(pd.to_numeric, errors="coerce").fillna(0)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    model = RandomForestClassifier(
        n_estimators=160, random_state=42, n_jobs=-1,
        class_weight="balanced", min_samples_leaf=2
    )
    started = time.time()
    model.fit(X_train, y_train)
    predictions = model.predict(X_test)

    metrics = {
        "trained": True,
        "model_type": "Random Forest",
        "dataset": "PhiUSIIL_Phishing_URL_Dataset",
        "dataset_rows_used": int(len(X)),
        "training_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "features": FEATURES,
        "label_mapping": {"0": "Phishing", "1": "Legitimate"},
        "split": {"test_size": 0.2, "random_state": 42, "stratified": True},
        "accuracy": round(float(accuracy_score(y_test, predictions)), 6),
        "precision_phishing": round(float(precision_score(y_test, predictions, pos_label=0)), 6),
        "recall_phishing": round(float(recall_score(y_test, predictions, pos_label=0)), 6),
        "f1_phishing": round(float(f1_score(y_test, predictions, pos_label=0)), 6),
        "precision_legitimate": round(float(precision_score(y_test, predictions, pos_label=1)), 6),
        "recall_legitimate": round(float(recall_score(y_test, predictions, pos_label=1)), 6),
        "f1_legitimate": round(float(f1_score(y_test, predictions, pos_label=1)), 6),
        "confusion_matrix_labels": ["phishing_0", "legitimate_1"],
        "confusion_matrix": confusion_matrix(y_test, predictions, labels=[0, 1]).tolist(),
        "training_seconds": round(time.time() - started, 2),
        "sklearn_version": sklearn.__version__,
        "warning": "Held-out results from this dataset do not guarantee real-world performance. The live feature extractor estimates these 10 features from a URL only."
    }

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {"pipeline": model, "columns": FEATURES, "classes": list(model.classes_)},
        MODEL_DIR / "model.joblib",
        compress=3
    )
    (RESULTS_DIR / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(json.dumps(metrics, indent=2))
    print(f"Saved model: {MODEL_DIR / 'model.joblib'}")
    print(f"Saved metrics: {RESULTS_DIR / 'metrics.json'}")

if __name__ == "__main__":
    main()
