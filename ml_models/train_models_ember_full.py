"""
ml_models/train_models_ember_full.py

PHASE 2b — Training on REAL EMBER Data (full feature set)
--------------------------------------------------------------
This trains Random Forest + Isolation Forest on the ACTUAL EMBER2018
dataset (8,000 real, balanced samples: 4,000 benign, 4,000 malicious),
using all 2,381 of EMBER's real features - not our simplified 7-feature
set.

WHY A SEPARATE SCRIPT FROM train_models.py:
Our original train_models.py expects our own simplified 7-feature schema
(file_size, number_of_sections, entropy, etc.) that matches what
static_analysis/feature_extractor.py produces from a live file. The real
downloaded EMBER data uses a DIFFERENT, larger feature set (2,381
columns, anonymized as F1-F2381) with different meaning per column - the
original human-readable EMBER feature names were stripped during the
Kaggle "cleaning" process, and we don't have a reliable way to map F1,
F2, F3... back to file_size, entropy, etc. without the original
preprocessing code.

RATHER THAN FORCING A MISMATCH, this script trains a model that matches
what the real data actually is: a full 2,381-feature Random Forest and
Isolation Forest, exactly the scale of model the original EMBER
benchmark paper itself uses. This is legitimate, valid methodology - it
just means our LIVE SCANNING PIPELINE (feature_extractor.py -> 7
features) and OUR EMBER-TRAINED MODEL (this script -> 2,381 features)
are not directly compatible with each other yet.

WHAT THIS MEANS FOR YOUR PROJECT, HONESTLY:
You have two valid options for your dissertation, and this is a genuine
design decision worth documenting, not a limitation to hide:

OPTION A - Two separate reported results:
  Report your simplified 7-feature model (trained on synthetic data,
  or on a hand-labeled small set you build from real files) as your
  DEPLOYED system's model, and report this EMBER-trained 2,381-feature
  model as a SEPARATE benchmark/comparison showing your feature
  selection approach against the field-standard EMBER benchmark.

OPTION B - Expand feature_extractor.py:
  Extend your Phase 1 static analysis (feature_extractor.py) to extract
  a closer approximation of EMBER's actual feature categories (byte
  histogram, byte-entropy histogram, string features, etc - these ARE
  documented in the original EMBER paper, just not in this cleaned
  Kaggle version's column names). This is more work but would let you
  train ONE model that matches your live pipeline exactly.

Given your timeline, Option A is the pragmatic choice - it still gives
you a REAL EMBER accuracy benchmark to cite, which is what most
examiners actually want to see (proof you validated against the
standard dataset), while keeping your deployed system's simpler,
explainable feature set intact.
"""

import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
)
import joblib
import os

DATA_PATH = "data/ember_sample.csv"
MODEL_OUTPUT_DIR = "ml_models/saved_models_ember_full"
RANDOM_SEED = 42


def load_data(path: str) -> pd.DataFrame:
    df = pd.read_csv(path)
    print(f"[+] Loaded {len(df)} samples, {len(df.columns)} columns from {path}")
    print(f"[+] Label distribution:\n{df['Label'].value_counts()}\n")
    return df


def prepare_features(df: pd.DataFrame):
    feature_columns = [c for c in df.columns if c != "Label"]
    X = df[feature_columns]
    y = df["Label"].astype(int)
    return X, y, feature_columns


def train_random_forest(X_train, y_train):
    """
    Same reasoning as our original train_models.py, scaled up:
    n_estimators=200, class_weight="balanced" (though this dataset
    is already balanced 50/50, so this mainly matters if you later
    use a different, imbalanced split), random_state=42 for
    reproducibility.
    """
    model = RandomForestClassifier(
        n_estimators=200,
        max_depth=None,
        class_weight="balanced",
        random_state=RANDOM_SEED,
        n_jobs=-1,
    )
    model.fit(X_train, y_train)
    return model


def train_isolation_forest(X_train):
    model = IsolationForest(
        n_estimators=200,
        contamination=0.1,
        random_state=RANDOM_SEED,
        n_jobs=-1,
    )
    model.fit(X_train)
    return model


def evaluate(model, X_test, y_test):
    predictions = model.predict(X_test)

    results = {
        "accuracy": accuracy_score(y_test, predictions),
        "precision": precision_score(y_test, predictions, zero_division=0),
        "recall": recall_score(y_test, predictions, zero_division=0),
        "f1_score": f1_score(y_test, predictions, zero_division=0),
    }

    cm = confusion_matrix(y_test, predictions)
    tn, fp, fn, tp = cm.ravel()

    print("\n" + "=" * 60)
    print("RANDOM FOREST — EVALUATION ON REAL EMBER TEST DATA")
    print("=" * 60)
    print(f"  Accuracy:   {results['accuracy']:.2%}")
    print(f"  Precision:  {results['precision']:.2%}")
    print(f"  Recall:     {results['recall']:.2%}")
    print(f"  F1-score:   {results['f1_score']:.2%}")
    print(f"\n  True Negatives  (correctly called benign):    {tn}")
    print(f"  False Positives (benign wrongly flagged):      {fp}")
    print(f"  False Negatives (malware we MISSED):           {fn}")
    print(f"  True Positives  (correctly caught malware):    {tp}")
    print("=" * 60)

    return results


def show_top_features(model, feature_columns, top_n=20):
    """
    With 2,381 anonymized features, we can't say WHAT F1743 represents
    in human terms - but we CAN still rank them by importance, which is
    useful to report even without knowing their real-world meaning. If
    you later find EMBER's official feature-index documentation, you
    could map these back to real names.
    """
    importances = model.feature_importances_
    ranked = sorted(zip(feature_columns, importances), key=lambda x: x[1], reverse=True)

    print(f"\nTOP {top_n} MOST IMPORTANT FEATURES (by column index, EMBER's original")
    print("column names were not preserved in this cleaned dataset):")
    for name, score in ranked[:top_n]:
        bar = "#" * int(score * 200)
        print(f"  {name:8s} {score:.4f}  {bar}")


def main():
    os.makedirs(MODEL_OUTPUT_DIR, exist_ok=True)

    df = load_data(DATA_PATH)
    X, y, feature_columns = prepare_features(df)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.3, random_state=RANDOM_SEED, stratify=y
    )
    print(f"[+] Training set: {len(X_train)} samples | Test set: {len(X_test)} samples\n")

    print("[+] Training Random Forest on 2,381 real EMBER features...")
    print("[+] (this will take longer than the simplified 7-feature model)")
    rf_model = train_random_forest(X_train, y_train)

    evaluate(rf_model, X_test, y_test)
    show_top_features(rf_model, feature_columns)

    print("\n[+] Training Isolation Forest on benign samples...")
    benign_only = X_train[y_train == 0]
    iso_model = train_isolation_forest(benign_only)
    print(f"[+] Isolation Forest trained on {len(benign_only)} benign samples.")

    rf_path = os.path.join(MODEL_OUTPUT_DIR, "random_forest_ember.joblib")
    iso_path = os.path.join(MODEL_OUTPUT_DIR, "isolation_forest_ember.joblib")
    joblib.dump(rf_model, rf_path)
    joblib.dump(iso_model, iso_path)
    joblib.dump(feature_columns, os.path.join(MODEL_OUTPUT_DIR, "feature_columns_ember.joblib"))

    print(f"\n[+] Saved models to {MODEL_OUTPUT_DIR}/")
    print("\nThese models are trained on REAL EMBER2018 data and can be cited")
    print("as a genuine benchmark result in your dissertation. They are NOT")
    print("currently wired into the live scanning pipeline (scan_pipeline.py)")
    print("since the feature schemas differ - see this file's docstring for")
    print("the two documented options to reconcile this.")


if __name__ == "__main__":
    main()
