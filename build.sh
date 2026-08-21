#!/usr/bin/env bash
# build.sh
#
# Render runs this as the "Build Command" for the backend web service.
# It installs dependencies AND trains the ML models, since we don't
# commit the trained model files (.joblib) to git - they're
# regeneratable binary artifacts, not source code, and keeping them out
# of git keeps the repo small and avoids stale/inconsistent model files.
#
# If you later switch to a persistent disk or object storage for models,
# you can remove the training step here and load pre-trained models
# from storage instead.

set -o errexit  # exit immediately if any command fails

pip install -r requirements.txt

# Generate the synthetic training data and train the simplified
# 7-feature model used by the live scanning pipeline.
python data/generate_sample_data.py
python ml_models/train_models.py

echo "Build complete: dependencies installed, models trained."
