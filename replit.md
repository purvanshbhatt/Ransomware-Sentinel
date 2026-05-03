# Ransomware Detection System

## Overview

AI-powered ransomware detection system using Sysmon logs. Includes a FastAPI backend, Streamlit SOC dashboard, ML detection engine (Random Forest + Isolation Forest), attack simulation, and DFIR forensic tooling.

## Stack

- **Language**: Python 3
- **Backend**: FastAPI + Uvicorn (port 8000)
- **Dashboard**: Streamlit (port 8099)
- **ML**: Scikit-learn (Random Forest, Isolation Forest)
- **Data**: Pandas, NumPy, SciPy
- **Visualization**: Plotly

## Project Structure

```
ransomware-detector/
├── backend/
│   ├── main.py           # FastAPI REST API
│   ├── ingestion.py      # Sysmon log parsing (JSON/CSV)
│   ├── features.py       # Feature engineering
│   ├── models.py         # RF + IF model training & prediction
│   ├── detection.py      # Detection engine & alert generation
│   ├── simulation.py     # Ransomware attack simulation
│   ├── dfir.py           # DFIR session storage & export
│   ├── evaluation.py     # Model evaluation metrics
│   └── data_generator.py # Synthetic dataset generation
├── dashboard/
│   └── app.py            # Streamlit SOC dashboard
└── data/
    ├── synthetic/        # Generated training logs
    ├── models/           # Saved ML models
    └── saved/            # DFIR forensic sessions
```

## Workflows

- **Ransomware API (FastAPI)** — `cd ransomware-detector/backend && python main.py` (port 8000)
- **Ransomware Dashboard (Streamlit)** — Streamlit dashboard on port 8099

## Key API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/train_model` | Train RF + IF models on synthetic data |
| POST | `/analyze_logs` | Upload & analyze Sysmon log file |
| POST | `/simulate_attack` | Run ransomware simulation |
| GET | `/alerts` | Get detection alerts |
| POST | `/evaluate` | Model evaluation metrics |
| GET | `/dfir/sessions` | List DFIR sessions |

## Quick Start

1. Open the Streamlit dashboard
2. Go to **Train Model** → click "Train Models" (generates synthetic data + trains both models)
3. Go to **Attack Simulation** → run "Rapid File Encryption" or "Combined Attack"
4. View alerts in **Alert Center**
5. Run evaluation in **Evaluation** page
6. Browse stored forensic sessions in **DFIR**

## Sysmon Event IDs Supported

- **1**: Process Creation
- **3**: Network Connection
- **11**: File Creation
- **13**: Registry Set Value

## ML Pipeline

- Feature extraction: process frequency, file entropy, suspicious parent-child chains, external IPs
- Random Forest (supervised, 200 estimators) — labeled data
- Isolation Forest (unsupervised, anomaly detection) — zero-day detection
- Ensemble scoring: `0.6 × RF_prob + 0.4 × IF_score`
- Risk levels: Critical (>0.8), High (0.6-0.8), Medium (0.3-0.6), Low (<0.3)

## Monorepo Note

The pnpm workspace also has `artifacts/api-server` (Node.js/Express) and `artifacts/mockup-sandbox`. These are separate from the Python ransomware detector system.
