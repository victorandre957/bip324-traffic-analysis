# BIP324 Traffic Analysis

Passive analysis of Bitcoin P2P v2/BIP324 packet captures.

The detector reads only PCAP metadata. It does not decrypt BIP324 or read
Bitcoin message types. Bitcoin Core logs and Warnet files are used only after
detection for validation and reproducibility.

The heuristics are experimental. Their output should be treated as candidates,
not decoded messages.

## What It Detects

- BIP324-like handshakes;
- block-like and compact-block-like bursts;
- possible block propagation episodes;
- inventory-like, request-like, and transaction-like bursts;
- possible transaction relay sequences;
- complementary TCP/IP fingerprints.

Detection combines payload sizes, direction, timing, TCP sessions,
retransmission handling, and multi-scale flow timelines.

## Requirements

- Python 3.11 or newer;
- a PCAP or PCAPNG capture;
- optional Bitcoin Core logs and `ip-map.txt` for validation.

## Setup

From this directory:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## Analyze Warnet Data

Place a lab run in `data_to_analysis/`, or point directly to its directory:

```bash
python run_analysis.py \
  --data-dir ../bip324-traffic-lab/results/run-YYYYMMDDHHMMSS \
  --compare-bitcoin-port-filter
```

The comparison runs three scopes:

- `all flows`: no initial filter;
- `bitcoin port`: flows involving regtest port `18444`;
- `BIP324 handshake filter`: flows selected by the passive handshake heuristic.

Reports are written to `results/`.

To use the default `data_to_analysis/` directory:

```bash
python run_analysis.py --compare-bitcoin-port-filter
```

## Analyze Mainnet Data

Place captures in `mainnet_data/` and run:

```bash
python run_analysis.py --mainnet --compare-bitcoin-port-filter
```

For another directory:

```bash
python run_analysis.py \
  --mainnet \
  --mainnet-data-dir "../Pcap b10c" \
  --dataset-prefix b10c \
  --output b10c_results
```

Compressed `.pcap.gz` and `.pcapng.gz` files are supported. Without matching
logs, the output contains candidate counts only; precision and recall are not
available.

## Expected Warnet Files

```text
run-YYYYMMDDHHMMSS/
  isp-capture.pcap
  tank-0001-debug.log
  ...
  tank-0005-debug.log
  ip-map.txt
  metadata.json
```

Only the PCAP is required for detection. The remaining files are optional
validation inputs.

## Main Outputs

| File | Purpose |
| --- | --- |
| `summary.json` | dataset and run summary |
| `passive_events.csv` | all passive candidates |
| `notebook_validation.csv` | TP, FP, FN, precision, recall, and F1 |
| `notebook_detection_scope_comparison.csv` | comparison between the three filters |
| `notebook_event_evidence.csv` | evidence associated with each candidate |
| `notebook_flow_timeline.csv` | 100 ms, 250 ms, and 1 s flow timelines |
| `notebook_handshake_flow_confusion.csv` | full-PCAP Bitcoin/noise handshake matrix |
| `notebook_handshake_noise_breakdown.csv` | handshake candidates by noise family |
| `notebook_tcp_fingerprints.csv` | complementary TCP/IP fingerprints |

Additional CSV files are written for detailed inspection.

## Notebooks

- `analyze_warnet.ipynb` reads `results/`;
- `analyze_mainnet.ipynb` reads `mainnet_results/`.

Run the analysis before opening a notebook. The notebooks display existing
reports and do not run the detector.

## Reproducibility

Keep the capture, matching logs, `ip-map.txt`, `metadata.json`, analysis command,
and generated reports together. A Warnet seed reproduces configured choices,
but exact packet timing can still vary with Kubernetes scheduling.
