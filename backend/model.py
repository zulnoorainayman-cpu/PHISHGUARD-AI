
"""Loads the trained URL-risk model and exposes transparent predictions."""
import json
import joblib
import pandas as pd

from config import MODEL_DIR, RESULTS_DIR
from url_features import extract_url_features


def status():
    metrics_file = RESULTS_DIR / "metrics.json"

    if not metrics_file.exists():
        return {
            "trained": False,
            "message": (
                "ML training pending: metrics.json was not found."
            )
        }

    try:
        metrics = json.loads(
            metrics_file.read_text(encoding="utf-8")
        )

        return {
            **metrics,
            "trained": bool(metrics.get("trained", False)),
            "rows": metrics.get("dataset_rows_used"),
            "precision": metrics.get("precision_phishing"),
            "recall": metrics.get("recall_phishing"),
            "f1": metrics.get("f1_phishing"),
            "feature_count": len(metrics.get("features", [])),
            "split_method": (
                "Stratified 80/20 train-test split"
                if metrics.get("split", {}).get("stratified")
                else "Train-test split"
            ),
            "roc_auc_phishing": None,
        }

    except (OSError, json.JSONDecodeError) as error:
        return {
            "trained": False,
            "message": f"Could not read model metrics: {error}"
        }


def load_model():
    model_file = MODEL_DIR / "model.joblib"

    if not model_file.exists():
        return None

    return joblib.load(model_file)


def assess_url(url):
    bundle = load_model()

    if bundle is None:
        return None

    features = extract_url_features(url)
    columns = bundle["columns"]

    row = pd.DataFrame(
        [[features[column] for column in columns]],
        columns=columns
    )

    pipeline = bundle["pipeline"]
    predicted = int(pipeline.predict(row)[0])
    probabilities = pipeline.predict_proba(row)[0]

    classes = list(bundle.get("classes", pipeline.classes_))
    phishing_probability = float(
        probabilities[classes.index(0)]
    )

    return {
        "available": True,
        "prediction": (
            "Phishing-like URL pattern"
            if predicted == 0
            else "Legitimate-like URL pattern"
        ),
        "predicted_label": predicted,
        "phishing_risk": round(phishing_probability, 4),
        "phishing_risk_percent": round(
            phishing_probability * 100, 1
        ),
        "features_used": len(columns),
        "model_type": "Random Forest",
        "scope": (
            "URL-pattern phishing risk only; "
            "not proof of cloning or fraud"
        )
    }
