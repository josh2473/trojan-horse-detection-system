# Trojan Horse Intelligent Detection System

A hybrid static-analysis + machine-learning system for detecting Trojan
horse malware, built by Vee, with build support from Josh (Z-nite Tech).

Based on: `Trojan_Horse_Intelligent_Detection_System_Requirements_and_Implementation_Design.docx`

---

## Project Status (as of Phase 3)

| Phase | Status | Description |
|---|---|---|
| 1. Static Analysis | ✅ Complete | PE file parsing, feature extraction |
| 2. Machine Learning Core | ✅ Complete | Random Forest + Isolation Forest |
| 2b. Real EMBER benchmark | ✅ Complete | Trained + evaluated on real EMBER2018 data (92.71% accuracy) |
| 3. Database + Dashboard + Risk Engine | ✅ Complete (backend/API) | Auth, scan pipeline, REST API |
| 4. Behavioral Analysis Integration | ✅ Complete (parser + risk integration) | Sandbox report parsing, 5-factor Risk Engine |
| 5. Reports + MITRE ATT&CK Mapping | ✅ Complete | PDF/HTML/XML reports, ATT&CK technique mapping |
| 6. Frontend | ✅ Complete, tested end-to-end in browser | Login, dashboard, scan, history, report downloads |

**Important honest note:** the ML models are currently trained on
SYNTHETIC data (`data/sample_training_data.csv`), generated purely to
test that the pipeline works end-to-end. Before any real results can be
reported in your dissertation, you MUST retrain on a real dataset (EMBER
recommended - see "Next Steps" below). Do not present synthetic-data
results as real findings.

**Important note on Cuckoo Sandbox:** the original Cuckoo Sandbox 2.x
project is no longer actively maintained (its GitHub repo is archived).
The recommended path is **CAPEv2** (github.com/kevoreilly/CAPEv2), the
most actively-maintained fork - it runs on Ubuntu with KVM virtualization
and shares Cuckoo's report structure/terminology, so it's a drop-in fit
for `app/core/behavioral_analysis.py`, which was written against that
shared JSON schema. You'll want to mention this in your literature
review as a deliberate, justified tooling choice.

---

## Project Structure

```
trojan_detector/
├── static_analysis/
│   └── feature_extractor.py       # Phase 1: PE file feature extraction
├── ml_models/
│   ├── train_models.py            # Phase 2: trains RF + Isolation Forest
│   └── saved_models/              # trained model files (.joblib)
├── app/
│   ├── main.py                    # FastAPI app entry point
│   ├── core/
│   │   ├── auth.py                # password hashing, JWT tokens
│   │   ├── dependencies.py        # auth dependency injection
│   │   ├── risk_engine.py         # combines all evidence into one verdict
│   │   └── scan_pipeline.py       # ties Phase 1 + 2 + risk engine together
│   ├── models/
│   │   ├── database.py            # SQLAlchemy models (User, Scan)
│   │   └── schemas.py             # Pydantic request/response schemas
│   └── routes/
│       ├── auth_routes.py         # /auth/register, /auth/login
│       └── scan_routes.py         # /scan, /history, /dashboard/stats
├── data/
│   ├── generate_sample_data.py    # creates synthetic training data
│   ├── sample_training_data.csv   # synthetic dataset (1000 samples)
│   ├── benign_test_sample.exe     # harmless test file
│   └── suspicious_test_sample.exe # harmless test file w/ flagged API call
└── requirements.txt
```

---

## Setup

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Generate synthetic training data (or replace with real EMBER data later)
python data/generate_sample_data.py

# 3. Train the ML models
python ml_models/train_models.py

# 4. Start the API server
uvicorn app.main:app --reload
```

Then visit **http://127.0.0.1:8000/docs** for interactive API
documentation - you can register a user, log in, and test file scanning
directly from that page.

### Running the frontend

The frontend is a standalone HTML/CSS/JS app (no build step needed) in
`frontend/index.html`. With the backend running (above), in a separate
terminal:

```bash
cd frontend
python -m http.server 8080
```

Then visit **http://127.0.0.1:8080/** in your browser. The frontend
talks to the backend at `http://127.0.0.1:8000` (hardcoded in
`frontend/index.html`'s `API_BASE` constant - update this if you deploy
the backend somewhere else).

Tested end-to-end via automated browser testing: registration, login,
drag-and-drop file upload, the risk gauge display, detection/evasion
detail tables, scan history, and PDF/HTML/XML report downloads all work
against the real backend.

### Real EMBER2018 benchmark results

`ml_models/train_models_ember_full.py` trains on 8,000 real, balanced
EMBER2018 samples (4,000 benign, 4,000 malicious), using all 2,381 of
EMBER's real features. Results on held-out test data (2,400 samples the
model never saw during training):

| Metric | Score |
|---|---|
| Accuracy | 92.71% |
| Precision | 93.84% |
| Recall | 91.42% |
| F1-score | 92.61% |

**These are genuine, citable numbers for your dissertation** - no
synthetic-data caveat needed. Run it yourself with:
```bash
python ml_models/train_models_ember_full.py
```
(requires `data/ember_sample.csv` - see "Converting real EMBER data"
below for how this sample was produced)

**Important architectural note:** the downloaded EMBER data's columns
are anonymized (`F1` through `F2381`, not descriptive names like
`file_size` or `entropy`) - this is a property of the cleaned Kaggle
export, not something we could avoid. This means the EMBER-trained model
above and your LIVE scanning pipeline's simplified 7-feature model
(`train_models.py`) are currently two separate models with different
feature schemas - they are not yet wired together. See the detailed
docstring in `train_models_ember_full.py` for two documented options to
reconcile this (report them as separate benchmark vs deployed-system
results, or expand `feature_extractor.py` to approximate EMBER's real
feature categories). Given typical project timelines, reporting both
results separately - EMBER benchmark validation alongside your deployed
system's simpler, explainable model - is a reasonable, defensible choice
and is honestly the more common pattern in real dissertations anyway.

### Deploying to Render

The repo includes `build.sh` (installs dependencies + trains the ML
models during build, since trained `.joblib` files aren't committed to
git) and is ready to deploy as two separate Render services.

**Backend (Web Service):**
1. On Render: New → Web Service → connect this GitHub repo
2. Runtime: Python 3
3. Build Command: `bash build.sh`
4. Start Command: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
5. Add an environment variable: `JWT_SECRET_KEY` = (generate with
   `python -c "import secrets; print(secrets.token_hex(32))"`)
6. Once deployed, note the backend's URL (e.g.
   `https://your-backend-name.onrender.com`)

**Frontend (Static Site):**
1. On Render: New → Static Site → connect this GitHub repo
2. Root Directory: `frontend`
3. Build Command: (leave blank - it's static HTML, no build step)
4. Publish Directory: `.`
5. Before deploying, edit `frontend/index.html`'s `API_BASE` constant
   near the top of the `<script>` tag to your backend's real Render URL
   from the step above, then commit and push that change

**Important limitations to know about (Render free tier):**
- **Database resets on redeploy.** SQLite writes to local disk, which
  Render's free tier does not persist across deploys or restarts. Fine
  for demos and development; for real persistent data, upgrade to a
  paid instance with a persistent disk, or switch to a managed Postgres
  database (Render offers this - would require updating `DATABASE_URL`
  in `app/models/database.py`)
- **Free tier services sleep after inactivity** and take ~30-60 seconds
  to wake on the next request - expected, not a bug, if the first
  request after a while feels slow
- Once you also add real behavioral analysis (Phase 4, CAPEv2), that
  runs on Vee's own isolated VM, not on Render - Render only hosts the
  API and frontend, not sandbox execution

### Converting real EMBER data

We already have a working real sample: `data/ember_sample.csv` (8,000
rows, balanced, produced from the Kaggle `dhoogla/ember-2018-v2-features`
dataset using `sample_ember.py`, run locally since the full ~539MB file
exceeds upload limits). If you want a larger or different sample, rerun
`sample_ember.py` against the full parquet file with a different
`SAMPLE_SIZE`.

**Correction to earlier assumption:** `convert_ember_data.py` (below)
was written before we had real data, assuming EMBER's tabular export
would have descriptive column names like `general.size`. It does not -
the real columns are anonymized (`F1`-`F2381`). That script is kept for
reference but is NOT the path we actually used - `train_models_ember_full.py`
(above) trains directly on the real anonymized columns instead, which
turned out to be the more practical approach.

---

## API Endpoints (tested and working)

| Method | Endpoint | Description |
|---|---|---|
| POST | `/auth/register` | Create a new user account |
| POST | `/auth/login` | Log in, receive a JWT token |
| GET, PUT | `/auth/me/date-of-birth` | Read or save your own date of birth |
| POST | `/scan` | Upload a `.exe`/`.dll` file for analysis |
| GET | `/history` | Get your scan history |
| GET | `/dashboard/stats` | Get dashboard summary stats |
| GET | `/scan/search/{hash}` | Search a previous scan by SHA-256 hash |
| GET | `/scan/{scan_id}/report/{format}` | Download a report (`format` = `pdf`, `html`, or `xml`) |

All endpoints except `/auth/register` and `/auth/login` require an
`Authorization: Bearer <token>` header.

---

## Next Steps

### Immediate priority: Real training data
1. Download the **EMBER2018** dataset from `github.com/elastic/ember`
2. Write a converter script to reshape EMBER's format into the CSV
   columns `train_models.py` expects (`file_size`, `number_of_sections`,
   `max_section_entropy`, `avg_section_entropy`,
   `total_imported_functions`, `suspicious_api_count`,
   `has_digital_signature`, `label`)
3. Re-run `train_models.py` and record REAL accuracy/precision/recall
   numbers for your Chapter 4

### Phase 4: Behavioral Analysis — what's left
The parser and Risk Engine integration are done and tested (see
`app/core/behavioral_analysis.py`). What remains is entirely on Vee's
side, following her university's ethics/safety guidance:
- Install **CAPEv2** in an isolated VM (Ubuntu + KVM)
- Submit real (or EICAR-test / academically-sourced) samples through it
- Feed the resulting JSON report path into
  `ScanPipeline.scan_file(filepath, behavioral_report_path=...)`
- Verify field names in a REAL report match what
  `behavioral_analysis.py` expects (`network`, `dropped`, `behavior`,
  `signatures`) - minor adjustments may be needed depending on your
  CAPEv2 version

### Remaining for final defense
- **Decide how to present the two models** in your dissertation: the
  EMBER benchmark model (real data, 92.71% accuracy, 2,381 features) vs
  your deployed system's model (currently synthetic data, 7 interpretable
  features). Recommended: present both, explain why (benchmark validation
  vs an explainable, low-latency live-scanning feature set)
- **Optional but strengthens the project**: expand
  `feature_extractor.py` to approximate more of EMBER's real feature
  categories (byte histogram, byte-entropy histogram - documented in the
  original EMBER paper) so a single model could eventually serve both
  purposes
- **Expand the MITRE ATT&CK mapping table** (`app/core/mitre_mapping.py`)
  as you cover more techniques in your literature review
- **Tune Risk Engine weights** (`app/core/risk_engine.py`) against real
  validation data, and document your reasoning
- **Write up Chapter 4/5** using the real EMBER numbers above, plus the
  Scenario 2 vs Scenario 3 comparison from `risk_engine.py`'s self-test
  as a concrete example of how behavioral analysis improves detection
  confidence

---

## Known Limitations (be upfront about these in your writeup)

- **Synthetic training data**: current model accuracy is not
  representative of real-world performance
- **Polymorphism detection**: currently a rough heuristic (high entropy
  + few sections), not true polymorphism detection, which normally
  requires comparing multiple samples of the same malware family
- **No live execution yet**: current system is static analysis + ML
  only; behavioral analysis (Phase 4) will add a third evidence layer
- **Risk Engine weights**: the scoring weights in `risk_engine.py` are
  reasonable starting defaults, not empirically tuned - a good source of
  genuine analysis for your Chapter 4 would be testing different weight
  configurations against your validation set
