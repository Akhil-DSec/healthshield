# Installation

## Requirements
- Python 3.12
- ~200 MB disk (venv included)

## Steps
```bash
git clone https://github.com/Akhil-DSec/healthshield.git
cd healthshield
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python cli.py incident_scenario
.venv/bin/python scripts/seed_data.py
.venv/bin/streamlit run app.py        # http://localhost:8501
```

## Run the API
```bash
.venv/bin/uvicorn src.api:app --port 8507
curl http://localhost:8507/health
curl http://localhost:8507/dashboard
```

## Run the tests
```bash
.venv/bin/python -m pytest tests/ -q
```

## Regenerate data and diagrams
```bash
.venv/bin/python scripts/generate_sample_data.py   # data/*.json
.venv/bin/python scripts/make_diagrams.py          # docs/architecture.png,
                                                  # docs/screenshots/*.png
```

## Splunk (optional, not tested here)
See `docs/SPLUNK_SETUP.md`. Splunk is not required to run the app.
