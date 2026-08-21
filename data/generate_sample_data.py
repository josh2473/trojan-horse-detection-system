"""
generate_sample_data.py

This creates a SYNTHETIC dataset that mimics realistic patterns so you can
test the full ML pipeline (train_models.py) right now, without needing the
real EMBER dataset downloaded yet.

IMPORTANT: This is for TESTING THE PIPELINE ONLY. It is not real training
data and your final results must come from the actual EMBER dataset (or
another real, properly-cited dataset) — examiners will expect that, and
your document explicitly says never to present assumed results as real.

The patterns below are deliberately simplified versions of real tendencies
found in malware research:
  - malicious files tend to have higher section entropy (packing/encryption)
  - malicious files tend to call more suspicious APIs
  - malicious files are less often digitally signed
  - benign files tend to import more total functions (more "normal" library use)
"""

import numpy as np
import pandas as pd

np.random.seed(42)

N_BENIGN = 500
N_MALICIOUS = 500


def generate_benign_samples(n):
    return pd.DataFrame({
        "file_size": np.random.randint(50_000, 5_000_000, n),
        "number_of_sections": np.random.randint(4, 12, n),
        "max_section_entropy": np.random.normal(5.5, 0.8, n).clip(0, 8),
        "avg_section_entropy": np.random.normal(4.0, 0.7, n).clip(0, 8),
        "total_imported_functions": np.random.randint(20, 300, n),
        "suspicious_api_count": np.random.poisson(0.3, n),
        "has_digital_signature": np.random.choice([0, 1], n, p=[0.4, 0.6]),
        "label": 0,
    })


def generate_malicious_samples(n):
    return pd.DataFrame({
        "file_size": np.random.randint(10_000, 2_000_000, n),
        "number_of_sections": np.random.randint(2, 8, n),
        "max_section_entropy": np.random.normal(7.2, 0.6, n).clip(0, 8),
        "avg_section_entropy": np.random.normal(6.0, 1.0, n).clip(0, 8),
        "total_imported_functions": np.random.randint(5, 80, n),
        "suspicious_api_count": np.random.poisson(3.5, n),
        "has_digital_signature": np.random.choice([0, 1], n, p=[0.9, 0.1]),
        "label": 1,
    })


if __name__ == "__main__":
    benign = generate_benign_samples(N_BENIGN)
    malicious = generate_malicious_samples(N_MALICIOUS)

    dataset = pd.concat([benign, malicious], ignore_index=True)
    dataset = dataset.sample(frac=1, random_state=42).reset_index(drop=True)  # shuffle

    dataset.to_csv("data/sample_training_data.csv", index=False)
    print(f"Generated {len(dataset)} synthetic samples -> data/sample_training_data.csv")
    print(dataset.head())
