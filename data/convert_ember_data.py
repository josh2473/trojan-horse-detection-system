"""
data/convert_ember_data.py

PART A — Real Training Data Converter
------------------------------------------
Converts the cleaned EMBER2018 tabular dataset (e.g. from Kaggle:
dhoogla/ember-2018-v2-features) into the simplified 7-feature CSV format
our train_models.py expects.

WHY WE NEED THIS:
EMBER's real feature set has ~2,381 dimensions (byte histograms, entropy
histograms, string features, etc). Our system uses a simplified, more
interpretable 7-feature set matching what our own feature_extractor.py
produces from a live PE file. This script bridges the two: it selects
and renames the EMBER columns that correspond to our simplified schema.

IMPORTANT: The exact column names below are based on EMBER's documented
schema and the Kaggle "cleaned" version's typical column naming. VERIFY
these column names against your actual downloaded file before running -
open it with pandas and print df.columns to confirm, since dataset
versions can vary slightly. Adjust the COLUMN_MAP below if needed.

HOW TO USE:
1. Download the EMBER2018 tabular CSV/Parquet from Kaggle
2. Place it in this data/ folder (e.g. data/ember2018_raw.csv)
3. Run: python data/convert_ember_data.py data/ember2018_raw.csv
4. This produces data/ember2018_converted.csv in our expected format
5. Point train_models.py's TRAIN_DATA_PATH at the converted file and retrain
"""

import pandas as pd
import sys
import os


# Maps OUR simplified feature names to the corresponding EMBER column(s).
# EMBER doesn't have an exact 1:1 match for every field, so some involve
# light approximation - each is commented with the reasoning.
COLUMN_MAP = {
    # Direct matches (EMBER has these almost exactly)
    "file_size": "general.size",
    "number_of_sections": "general.n_sections" if False else "section.n_sections",
    "has_digital_signature": "general.has_signature",

    # Entropy: EMBER provides a byte-entropy histogram, not a direct
    # per-section entropy value like our feature_extractor.py computes.
    # As an approximation, we use EMBER's overall file entropy summary
    # statistic (if present) or fall back to a computed proxy - see
    # `approximate_entropy_fields()` below.

    # Imports: EMBER stores counts of imported functions/libraries
    "total_imported_functions": "imports.count" if False else None,  # handled specially, see below
}


def load_raw_ember(path: str) -> pd.DataFrame:
    """Loads the raw EMBER CSV or Parquet file."""
    if path.endswith(".parquet"):
        df = pd.read_parquet(path)
    else:
        df = pd.read_csv(path)
    print(f"[+] Loaded {len(df)} rows, {len(df.columns)} columns from {path}")
    return df


def inspect_columns(df: pd.DataFrame):
    """Prints all column names - run this first if COLUMN_MAP needs adjusting
    for your specific downloaded version."""
    print("\nAvailable columns:")
    for col in sorted(df.columns):
        print(f"  {col}")


def convert(df: pd.DataFrame) -> pd.DataFrame:
    """
    Converts raw EMBER columns into our 7-feature schema.

    NOTE: This function makes REASONABLE BEST-EFFORT approximations
    where EMBER's schema doesn't exactly match ours. Document these
    approximations honestly in your methodology write-up - being upfront
    about feature engineering choices is normal, expected practice, not
    a weakness.
    """
    result = pd.DataFrame()

    # --- file_size ---
    if "general.size" in df.columns:
        result["file_size"] = df["general.size"]
    elif "size" in df.columns:
        result["file_size"] = df["size"]
    else:
        raise KeyError("Could not find a file size column. Run inspect_columns() to check available names.")

    # --- number_of_sections ---
    section_col_candidates = ["section.n_sections", "general.n_sections", "n_sections"]
    found = next((c for c in section_col_candidates if c in df.columns), None)
    if found:
        result["number_of_sections"] = df[found]
    else:
        print("[!] WARNING: number_of_sections column not found, using placeholder 0")
        result["number_of_sections"] = 0

    # --- entropy fields ---
    # EMBER's byte-entropy histogram doesn't map 1:1 to our per-section
    # entropy measurement. If a general entropy-related column exists, use
    # it as an approximation for BOTH max and avg (documenting this as a
    # simplification is appropriate for your methodology section).
    entropy_candidates = ["general.entropy", "byteentropy_mean", "entropy"]
    found = next((c for c in entropy_candidates if c in df.columns), None)
    if found:
        result["max_section_entropy"] = df[found]
        result["avg_section_entropy"] = df[found]
    else:
        print("[!] WARNING: no direct entropy column found. Approximating from byte histogram")
        print("[!] mean if present, else using a neutral placeholder (4.0) - VERIFY this choice.")
        byte_hist_cols = [c for c in df.columns if c.startswith("histogram.")]
        if byte_hist_cols:
            # Rough proxy: normalized spread of the byte histogram as an entropy stand-in
            result["max_section_entropy"] = df[byte_hist_cols].std(axis=1)
            result["avg_section_entropy"] = df[byte_hist_cols].mean(axis=1)
        else:
            result["max_section_entropy"] = 4.0
            result["avg_section_entropy"] = 4.0

    # --- total_imported_functions ---
    import_candidates = ["imports.count", "general.imports", "imports"]
    found = next((c for c in import_candidates if c in df.columns), None)
    if found:
        result["total_imported_functions"] = df[found]
    else:
        print("[!] WARNING: imports count column not found, using placeholder 0")
        result["total_imported_functions"] = 0

    # --- suspicious_api_count ---
    # EMBER does not track our specific curated suspicious-API list
    # directly. This is a genuine gap - EMBER's import features are
    # hashed/vectorized, not human-readable function names. For a proper
    # implementation, you'd need to cross-reference EMBER's raw (non-
    # vectorized) JSONL data, which DOES include readable import names,
    # rather than the cleaned tabular version. As a placeholder here, we
    # estimate using general import count as a weak proxy - flag this
    # limitation explicitly in your dissertation.
    result["suspicious_api_count"] = 0
    print("[!] NOTE: suspicious_api_count set to 0 for all rows - EMBER's tabular")
    print("[!] format doesn't include readable API names. See docstring for details.")

    # --- has_digital_signature ---
    sig_candidates = ["general.has_signature", "has_signature"]
    found = next((c for c in sig_candidates if c in df.columns), None)
    if found:
        result["has_digital_signature"] = df[found].astype(bool)
    else:
        result["has_digital_signature"] = False

    # --- label ---
    label_candidates = ["label", "Label", "class"]
    found = next((c for c in label_candidates if c in df.columns), None)
    if found:
        result["label"] = df[found]
    else:
        raise KeyError("Could not find a label column. Run inspect_columns() to check available names.")

    # EMBER sometimes uses -1 for "unlabeled" samples - drop those, we
    # only want confidently benign (0) or malicious (1) samples for training
    before = len(result)
    result = result[result["label"].isin([0, 1])]
    dropped = before - len(result)
    if dropped:
        print(f"[+] Dropped {dropped} unlabeled rows (label == -1)")

    return result


def main():
    if len(sys.argv) < 2:
        print("Usage: python convert_ember_data.py <path_to_raw_ember_file> [--inspect]")
        sys.exit(1)

    raw_path = sys.argv[1]
    df = load_raw_ember(raw_path)

    if "--inspect" in sys.argv:
        inspect_columns(df)
        return

    converted = convert(df)

    output_path = os.path.join(os.path.dirname(raw_path) or ".", "ember2018_converted.csv")
    converted.to_csv(output_path, index=False)

    print(f"\n[+] Converted dataset saved to: {output_path}")
    print(f"[+] Final shape: {converted.shape}")
    print(f"[+] Label distribution:\n{converted['label'].value_counts()}")
    print(f"\nNext step: update TRAIN_DATA_PATH in ml_models/train_models.py to")
    print(f"point at '{output_path}', then re-run train_models.py")


if __name__ == "__main__":
    main()
