"""
train_models.py

PHASE 2 — Machine Learning Core
--------------------------------
This script trains TWO models on labeled file-feature data:

1. RANDOM FOREST (supervised classifier)
   Learns from examples that are ALREADY labeled "benign" or "malicious".
   Given a new file's features, it predicts a probability of being malicious.
   Think of it as: hundreds of decision trees, each asking questions like
   "is max_section_entropy > 7.2?" or "is suspicious_api_count > 3?", then
   voting on the final answer. Random Forest is a good first choice because
   it's hard to overfit, doesn't need feature scaling, and gives you
   feature-importance rankings for free (useful for your Chapter 4 results).

2. ISOLATION FOREST (unsupervised anomaly detector)
   Does NOT use labels. It learns what "normal" data looks like and flags
   anything that sits apart from the crowd. This matters because it can
   catch a brand-new Trojan variant that doesn't resemble ANY training
   example — something Random Forest alone might miss, since Random Forest
   can only recognize patterns it was explicitly trained on.

Together, these two give your "Intelligence Engine" (Phase 3) two
independent opinions to weigh, exactly as your project document describes.

HOW TO USE THIS SCRIPT WITH REAL EMBER DATA LATER:
Once you download the actual EMBER dataset, you'll have a large CSV/JSONL
of features + labels. Point TRAIN_DATA_PATH at that file (after converting
it to the same column format used here) and re-run this script. Nothing
else needs to change.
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
    classification_report,
)
import joblib
import os

# ---------------------------------------------------------------------
# CONFIG
# ---------------------------------------------------------------------
TRAIN_DATA_PATH = "data/sample_training_data.csv"
MODEL_OUTPUT_DIR = "ml_models/saved_models"
RANDOM_SEED = 42  # fixes randomness so your results are reproducible - important for your defense


def load_data(path: str) -> pd.DataFrame:
    """
    Loads the training dataset. Expected columns match what our
    feature_extractor.py produces (numeric features only - text/list
    columns like 'suspicious_apis_found' are dropped before training,
    since ML models need numbers, not lists of names).
    """
    df = pd.read_csv(path)
    print(f"[+] Loaded {len(df)} samples from {path}")
    print(f"[+] Label distribution:\n{df['label'].value_counts()}\n")
    return df


def prepare_features(df: pd.DataFrame):
    """
    Splits the dataframe into X (features) and y (labels).

    label column convention: 0 = benign, 1 = malicious
    (this matches the convention used by EMBER and most malware datasets,
    so sticking with it means less work later when you switch to real data)
    """
    feature_columns = [
        "file_size",
        "number_of_sections",
        "max_section_entropy",
        "avg_section_entropy",
        "total_imported_functions",
        "suspicious_api_count",
        "has_digital_signature",
    ]

    X = df[feature_columns].copy()
    y = df["label"].copy()

    # Convert boolean column to 0/1 - models need numbers, not True/False
    X["has_digital_signature"] = X["has_digital_signature"].astype(int)

    return X, y, feature_columns


def train_random_forest(X_train, y_train):
    """
    Trains the supervised classifier.

    Key parameters explained (you'll want to understand these for your
    defense - examiners often ask "why these values?"):

    n_estimators=200   -> number of individual decision trees in the forest.
                           More trees = more stable predictions, at the cost
                           of training time. 200 is a solid, common default.

    max_depth=None      -> trees grow until leaves are pure. We could limit
                           this to prevent overfitting on a small dataset,
                           but Random Forest is naturally resistant to
                           overfitting because of how it averages many trees.

    class_weight="balanced" -> IMPORTANT if your dataset has more benign
                           than malicious samples (or vice versa). This
                           tells the model to pay proportionally more
                           attention to the minority class, so it doesn't
                           just learn to always predict the majority class.

    random_state=42     -> makes results reproducible - same input always
                           gives same output, which matters for reporting
                           results you can defend.
    """
    model = RandomForestClassifier(
        n_estimators=200,
        max_depth=None,
        class_weight="balanced",
        random_state=RANDOM_SEED,
        n_jobs=-1,  # use all CPU cores available
    )
    model.fit(X_train, y_train)
    return model


def train_isolation_forest(X_train):
    """
    Trains the anomaly detector.

    NOTE: Isolation Forest trains WITHOUT labels (unsupervised). We
    typically train it mainly on BENIGN samples, so it learns what
    "normal" looks like - then anything that looks statistically
    different gets flagged, whether or not it matches a known malware
    pattern. This is what lets it catch NEW / unseen Trojan variants.

    contamination=0.1 -> our estimate of what fraction of "normal-looking"
                          data might actually be anomalous. 0.1 (10%) is a
                          reasonable starting default; you should tune this
                          based on your actual validation results later.
    """
    model = IsolationForest(
        n_estimators=200,
        contamination=0.1,
        random_state=RANDOM_SEED,
        n_jobs=-1,
    )
    model.fit(X_train)
    return model


def evaluate_random_forest(model, X_test, y_test):
    """
    Evaluates the classifier using REAL metrics on held-out test data
    the model has never seen. Your project document is explicit that you
    must report actual tested numbers, never assumed ones - this function
    is what generates those honest numbers for your Chapter 4.
    """
    predictions = model.predict(X_test)

    results = {
        "accuracy": accuracy_score(y_test, predictions),
        "precision": precision_score(y_test, predictions, zero_division=0),
        "recall": recall_score(y_test, predictions, zero_division=0),
        "f1_score": f1_score(y_test, predictions, zero_division=0),
    }

    cm = confusion_matrix(y_test, predictions)
    # Confusion matrix layout:
    #                  Predicted Benign   Predicted Malicious
    # Actual Benign         TN                  FP
    # Actual Malicious      FN                  TP
    tn, fp, fn, tp = cm.ravel()

    print("\n" + "=" * 60)
    print("RANDOM FOREST — EVALUATION RESULTS (on held-out test set)")
    print("=" * 60)
    print(f"  Accuracy:   {results['accuracy']:.2%}")
    print(f"  Precision:  {results['precision']:.2%}  (of files flagged malicious, how many really were)")
    print(f"  Recall:     {results['recall']:.2%}  (of actual malicious files, how many we caught)")
    print(f"  F1-score:   {results['f1_score']:.2%}")
    print(f"\n  True Negatives  (correctly called benign):    {tn}")
    print(f"  False Positives (benign wrongly flagged):      {fp}")
    print(f"  False Negatives (malware we MISSED - risky!):  {fn}")
    print(f"  True Positives  (correctly caught malware):    {tp}")
    print("=" * 60)

    return results


def show_feature_importance(model, feature_columns):
    """
    Random Forest can tell us which features mattered most for its
    decisions. This is genuinely useful content for your Chapter 4 -
    it lets you explain WHY the model works, not just that it works.
    """
    importances = model.feature_importances_
    ranked = sorted(zip(feature_columns, importances), key=lambda x: x[1], reverse=True)

    print("\nFEATURE IMPORTANCE (which signals mattered most):")
    for name, score in ranked:
        bar = "#" * int(score * 50)
        print(f"  {name:28s} {score:.3f}  {bar}")


def main():
    os.makedirs(MODEL_OUTPUT_DIR, exist_ok=True)

    # 1. Load and prepare data
    df = load_data(TRAIN_DATA_PATH)
    X, y, feature_columns = prepare_features(df)

    # 2. Split into training and testing sets.
    # test_size=0.3 means 30% held back purely for evaluation - the model
    # never sees this data during training, so scoring it tells us how the
    # model performs on genuinely new, unseen files.
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.3, random_state=RANDOM_SEED, stratify=y
    )
    print(f"[+] Training set: {len(X_train)} samples | Test set: {len(X_test)} samples\n")

    # 3. Train Random Forest
    print("[+] Training Random Forest classifier...")
    rf_model = train_random_forest(X_train, y_train)

    # 4. Evaluate it honestly
    evaluate_random_forest(rf_model, X_test, y_test)
    show_feature_importance(rf_model, feature_columns)

    # 5. Train Isolation Forest (only on benign samples from the training set,
    # so it learns what "normal" looks like)
    print("\n[+] Training Isolation Forest anomaly detector...")
    benign_only = X_train[y_train == 0]
    iso_model = train_isolation_forest(benign_only)
    print(f"[+] Isolation Forest trained on {len(benign_only)} benign samples.")

    # 6. Save both models to disk so the dashboard (Phase 3) can load them
    rf_path = os.path.join(MODEL_OUTPUT_DIR, "random_forest.joblib")
    iso_path = os.path.join(MODEL_OUTPUT_DIR, "isolation_forest.joblib")
    joblib.dump(rf_model, rf_path)
    joblib.dump(iso_model, iso_path)
    print(f"\n[+] Saved Random Forest model to:    {rf_path}")
    print(f"[+] Saved Isolation Forest model to: {iso_path}")

    # Also save the feature column order - the dashboard MUST feed features
    # to the model in this exact same order, or predictions will be garbage.
    joblib.dump(feature_columns, os.path.join(MODEL_OUTPUT_DIR, "feature_columns.joblib"))
    print(f"[+] Saved feature column order for later use.\n")


if __name__ == "__main__":
    main()
