# Real-Time ML-Based Network IDS

A network intrusion detection system that uses machine learning. It is trained on the CIC-IDS2017 dataset, compares 7 models, and includes a live-capture detector that raises alerts with the attack type and the attacker's IP and MAC address.

University project, Computer Networks course, Horus University (Faculty of AI, Cyber Security).

## What it does
- Extracts network flow features (same names as CIC-IDS2017), shared by training and live detection
- Trains and compares 7 models, then saves the best one
- Captures packets live, builds flows, classifies them, and raises alerts
- Shows alerts on a Streamlit dashboard
- Optional: blocks the attacker with iptables (Linux only)

## Results
Best model in our tests: Random Forest, Macro-F1 ≈ 0.93.
Full comparison is produced by the training script (`model_comparison.csv`, `model_comparison.png`, `confusion_matrix.png`, `feature_importance.png`).

## Files
| File | Purpose |
|---|---|
| `features.py` | Flow feature extraction (shared by training and live) |
| `01_train_compare_ids.py` | Trains 7 models, compares, saves the best |
| `02_live_ids.py` | Live capture → flows → classification → alerts |
| `03_dashboard.py` | Live Streamlit dashboard |
| `04_demo_replay.py` | Demo mode (no network needed) |
| `attack_scripts.sh` | Attack scripts for the lab |

## Lab setup
VirtualBox with two machines on a Host-only network: Kali (attacker) and Ubuntu (victim + IDS). Attacks are meant to run only inside this isolated lab.

## How to run
1. Download CIC-IDS2017 (MachineLearningCSV) and put the CSV files in `data/`
2. `pip install -r requirements.txt`
3. Train: `python 01_train_compare_ids.py`
4. Live detection (Ubuntu): `sudo python3 02_live_ids.py --iface <interface> --ignore <your-host-ip>`
5. Dashboard: `streamlit run 03_dashboard.py`

## Demo mode
`04_demo_replay.py` replays real flows from CIC-IDS2017 through the trained model. It is **not** live capture, and the IPs/MACs in its alerts are made up for display. Real live detection is `02_live_ids.py`.

## Limitations
- A model trained only on the dataset can perform worse on lab traffic (different tools and network)
- Encrypted traffic limits what flow features can show
- The IDS runs on the same machine as the victim

## Dataset and citation
The dataset (about 1 GB) and the trained model are not included in this repo.
Sharafaldin, Lashkari, Ghorbani. "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018.

## Ethics
Run attacks only on machines and networks you own.
