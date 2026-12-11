# BIP324 Traffic Analysis — historical heuristics

This repository preserves the **pre-ML statistical/heuristic investigation**.
It reads passive PCAPs, proposes handshake/block/transaction candidates, and uses
Core logs afterwards to evaluate those candidates. It does not decrypt messages.
Its algorithms and outputs remain available for reproducing the earlier research.

## Which repository should I use?

| Task | Repository |
| --- | --- |
| Generate mixed network traffic and capture PCAP + ground truth | `bip324-traffic-lab` |
| Prepare PCAP inputs, label datasets, train/evaluate/predict/explain models | `bip324-traffic-ml` |
| Reproduce the original heuristics and statistical comparisons | **This repository** |

The current ML pipeline is self-contained. **Do not run this project to prepare
ML inputs.** Existing analysis CSVs remain importable by the ML compatibility path.

## Reproduce a historical analysis

Use the existing workspace environment, from `fellowship`:

```bash
source .venv/bin/activate
python bip324-traffic-analysis/run_analysis.py \
  --data-dir bip324-traffic-lab/results/your-run \
  --output bip324-traffic-analysis/results/new-comparison \
  --compare-bitcoin-port-filter
```

Choose a new output directory; keep historical reports and source captures.
The port-filter comparison is part of the old heuristic study, not the ML feature
selection policy. See `python bip324-traffic-analysis/run_analysis.py --help`.

If dependencies need installation, use `python -m pip install -e
./bip324-traffic-analysis` in the same root environment. No new environment is needed.

## Read only what you need

- [Legacy workflow](docs/legacy-workflow.md): existing dataset layouts, scopes,
  report files and mainnet examples.
- [Code map and boundaries](docs/architecture.md): readers, flow building,
  detection, validation and report output.
- `analyze_warnet.ipynb`, `analyze_mainnet.ipynb`: historical exploratory notebooks;
  open them with this directory as the working directory.

`mainnet_data/`, `data_to_analysis/`, `b10c_results/` and other existing result
folders are research data, not application code. No migration or deletion is
required. New protocol-classification work belongs in the lab/ML repositories.
