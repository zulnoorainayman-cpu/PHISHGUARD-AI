"""Loads the trained URL-risk model and exposes transparent predictions."""
import json
import joblib
import pandas as pd
from config import MODEL_DIR, RESULTS_DIR
from url_features import extract_url_features

def status():
    f = RESULTS_DIR / "metrics.json"
    if not f.exists():
        return {"trained": False, "message": "ML training pending: run machine_learning/train_model.py with the PhiUSIIL dataset."}
    return {"trained": True, **json.loads(f.read_text(encoding="utf-8"))}

def load_model():
    p = MODEL_DIR / "model.joblib"
    return joblib.load(p) if p.exists() else None

def assess_url(url):
    bundle = load_model()
    if bundle is None:
        return None
    features = extract_url_features(url)
    pipeline = bundle["pipeline"]
    row = pd.DataFrame([[features[c] for c in bundle["columns"]]], columns=bundle["columns"])
    predicted = int(pipeline.predict(row)[0])
    probabilities = pipeline.predict_proba(row)[0]
    classes = list(bundle.get("classes", pipeline.classes_))
    phishing_probability = float(probabilities[classes.index(0)])
    return {
        "available": True,
        "prediction": "Phishing-like URL pattern" if predicted == 0 else "Legitimate-like URL pattern",
        "predicted_label": predicted,
        "phishing_risk": round(phishing_probability, 4),
        "phishing_risk_percent": round(phishing_probability * 100, 1),
        "features_used": len(bundle["columns"]),
        "model_type": "Random Forest",
        "scope": "URL-pattern phishing risk only; not proof of cloning or fraud"
    }
