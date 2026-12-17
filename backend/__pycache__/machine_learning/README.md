# PHISHGUARD AI – trained URL-risk model

This folder contains the trained Random Forest model and evaluation summary for the PhiUSIIL URL dataset.

## Files
- `models/model.joblib`: model bundle loaded by `backend/model.py`.
- `results/metrics.json`: evaluation summary read by `backend/model.py`.
- `train_model.py`: reproducible training script. The original CSV is intentionally not included.

## Dataset
PhiUSIIL_Phishing_URL_Dataset.csv. The dataset's `label` convention used here is `0 = phishing`, `1 = legitimate`. The source column `NoOfDegitsInURL` is renamed to `NoOfDigitsInURL` to match the backend URL feature extractor.

## Re-train
From the repository root, run:
```bash
py -m pip install pandas numpy scikit-learn joblib
py machine_learning/train_model.py "C:\path\to\PhiUSIIL_Phishing_URL_Dataset.csv"
```

The script writes the two artifacts into the paths expected by `backend/config.py` and `backend/model.py`.

## Important limitation
The model uses 10 URL-derived features. Some are estimated by the live feature extractor from the submitted URL, while the PhiUSIIL dataset contains precomputed feature values. The reported metrics are a stratified held-out split from the same dataset, not an independent real-world benchmark. This model estimates phishing-like URL patterns; it does not prove that a website is cloned or fraudulent.
