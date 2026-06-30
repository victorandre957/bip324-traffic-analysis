# BIP324 Traffic Analysis

Passive analysis for Bitcoin P2P v2/BIP324 packet captures.

The analyzer reads PCAP metadata and writes CSV/JSON reports. Bitcoin Core logs
and `ip-map.txt` are used only to validate the passive detections and explain
false positives.

The current reports cover BIP324 handshakes, block arrivals, compact-block-sized
bursts, large transaction bursts, INV announcements, transaction relay
exchanges, and address-response-sized bursts.

For code structure and execution order, see `ARCHITECTURE.md`.

## Detection Criteria

- BIP324 handshake: TCP flow that passes explicit checks for encrypted-looking
  payloads, initial BIP324-sized flights, no cleartext protocol hint, and
  bidirectional exchange. Initial BIP324 flights are expected to be between
  `64` and `4159` bytes, and the validation window is `5s`.
- Block arrival: burst size close to the average logged block/compact-block
  size, with temporal support from nearby block-like bursts in other BIP324
  flows. Warnet uses the dataset's mined-block cadence; mainnet uses a `600s`
  block interval with a `120s` tolerance and keeps at most one candidate per
  expected interval.
- Block propagation wave: multi-flow passive signal where block-like or
  compact-block-like bursts appear across at least two BIP324 flows close in
  time. This is stricter than the isolated size threshold and is intended to
  reduce false positives from single-flow bursts.
- Compact block arrival: burst size close to the average logged `cmpctblock`
  message size, validated with a `4s` window.
- Large transaction: Warnet uses the 90th percentile of logged `tx` sizes;
  mainnet uses the 99th percentile to match mainnet-scale transaction
  outliers. Validation uses a `3s` window.
- INV announcement: small post-handshake burst between `20` and `180` bytes.
  The estimated inventory item count is `(bytes - 1) / 36`, rounded to the
  nearest item. Validation matches this against logged `inv` messages with a
  `3s` window.
- Transaction relay exchange: passive sequence in one TCP flow with a small
  inventory-like burst, a small opposite-direction request-like burst, and a
  later transaction-sized burst. The sequence matcher uses sub-second timeline
  buckets so it is more tolerant of TCP aggregation than the older fixed
  `INV -> GETDATA -> TX` bucket matcher. Warnet validation matches this against
  logged `inv -> getdata -> tx` sequences with a `5s` window.
- Address response: Warnet uses the average logged `addrv2` size and restricts
  candidates to early-session bursts; mainnet uses the 95th percentile of
  logged `addrv2` sizes and does not require the event to happen near session
  start. If no `addrv2` size is available, the detector uses a conservative
  fallback threshold of `232` bytes. Validation uses a `3s` window.

The derived byte thresholds for each run are written to
`notebook_dataset_scope.csv`.

For the included sample data, the current derived thresholds are:

| Profile | Block bytes | Compact block bytes | Large tx bytes | Address bytes | Block timing |
| --- | ---: | ---: | ---: | ---: | --- |
| Warnet | 271 | 271 | 518 | 21 | observed cadence, 6.36s in this sample |
| Mainnet | 1,528,423 | 24,057 | 2,779 | 232 | 600s interval, 120s tolerance |

## Requirements

- Python 3.11 or newer
- Warnet data in `data_to_analysis/`

The expected `data_to_analysis/` files are produced by `bip324-traffic-lab`.

## Setup

From this directory:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## Input

Default Warnet input:

```text
data_to_analysis/
  isp-capture.pcap
  tank-0001-debug.log
  tank-0002-debug.log
  tank-0003-debug.log
  tank-0004-debug.log
  tank-0005-debug.log
  ip-map.txt
  metadata.json
```

Runs can also be stored as subdirectories:

```text
data_to_analysis/
  run-YYYYMMDDHHMMSS/
    isp-capture.pcap
    tank-0001-debug.log
    tank-0002-debug.log
    tank-0003-debug.log
    tank-0004-debug.log
    tank-0005-debug.log
    ip-map.txt
    metadata.json
```

## Run

Warnet analysis:

```bash
python run_analysis.py
```

Warnet results are written to `results/`.

Warnet analysis with three comparison scopes:

```bash
python run_analysis.py --compare-bitcoin-port-filter
```

This writes:

- `*-all-flows`: isolated size/timing heuristics over every scoped flow;
- `*-bitcoin-port`: isolated size/timing heuristics only on flows using regtest
  Bitcoin port `18444`;
- `*-bip324-handshake`: the normal analysis, where block/transaction/address
  heuristics run only after a flow looks like BIP324.

Mainnet analysis:

```bash
python run_analysis.py --mainnet
```

Mainnet results are written to `mainnet_results/`.

Mainnet analysis with the same three comparison scopes. The port-filtered scope
uses Bitcoin mainnet port `8333`:

```bash
python run_analysis.py --mainnet --compare-bitcoin-port-filter
```

Mainnet PCAP-only analysis, without Bitcoin Core logs:

```bash
python run_analysis.py --mainnet --mainnet-data-dir "../Pcap b10c" --dataset-prefix b10c --output b10c_results
```

This mode accepts `.pcap`, `.pcapng`, `.pcap.gz`, and `.pcapng.gz` files. Without
logs, the analyzer reports passive detections only; validation, precision, and
recall are unavailable.

For PCAPs that were already filtered to `tcp port 8333`, such as the b10c
captures, the analyzer also writes mainnet handshake peer coverage reports:

- `notebook_mainnet_handshake_peer_summary.csv`: inferred local node IPs, number
  of distinct remote IPs, number of remote IPs with at least one BIP324
  handshake candidate, and candidate coverage.
- `notebook_mainnet_handshake_peer_details.csv`: one row per remote IP, with
  total flows and handshake-candidate flows.

These tables estimate how often the passive handshake heuristic marks distinct
peers in the filtered PCAP. They are not ground-truth accuracy metrics unless a
matching Bitcoin Core log is available.

When `--compare-bitcoin-port-filter` is used,
`notebook_detection_scope_comparison.csv` compares false positives, false
negatives, precision, recall, and F1 across the three scopes when logs are
available.

## Mainnet Capture

To create a mainnet dataset, run a local Bitcoin Core node with P2P v2 enabled
and capture its P2P traffic with `tcpdump`.

Example `bitcoin.conf` entries:

```text
v2transport=1
debug=net
debug=mempool
debug=cmpctblock
logtimemicros=1
```

Start Bitcoin Core, wait until it has active peers, then capture host traffic.
Capturing all host traffic gives the mainnet analysis real background noise;
capturing only `tcp port 8333` is useful for a Bitcoin-only control run.

```bash
sudo tcpdump -i any -w mainnet_data/captura_p2p_v2.pcap
```

If you want a Bitcoin-only capture instead, use `tcp port 8333` as the tcpdump
filter.

After the capture, copy the matching Bitcoin Core log to:

```text
mainnet_data/debug.log
```

Then run:

```bash
python run_analysis.py --mainnet
```

If the capture does not have a matching Bitcoin Core log, the same command still
runs in passive-only mode. The report will include flow features, passive
detections, candidate BIP324 handshakes, and event counts, but no ground-truth
evaluation.

Mainnet captures do not have labeled noise endpoints, so
`analyze_mainnet.ipynb` omits the noise-confusion view.

## Outputs

- `summary.json`
- `flow_features.csv`
- `passive_events.csv`
- `passive_timeline.csv`
- `log_events.csv`
- `evaluation.csv`
- `false_positive_events.csv`
- `notebook_dataset_scope.csv`
- `notebook_validation.csv`
- `notebook_detection_scope_comparison.csv`
- `notebook_port_filter_comparison.csv`
- `notebook_block_arrival_comparison.csv`
- `notebook_false_positive_noise.csv`
- `notebook_passive_summary.csv`
- `notebook_passive_timeseries.csv`
- `notebook_bip324_candidates.csv`
- `notebook_flow_timeline.csv`
- `notebook_event_evidence.csv`
- `notebook_inv_announcements.csv`
- `notebook_transaction_relay_exchange.csv`
- `notebook_mainnet_handshake_peer_summary.csv`
- `notebook_mainnet_handshake_peer_details.csv`

## Notebooks

Run the analysis first, then open:

- `analyze_warnet.ipynb`
- `analyze_mainnet.ipynb`

`analyze_warnet.ipynb` reads `results/`. `analyze_mainnet.ipynb` reads
`mainnet_results/`. They display tables only and do not run the analysis
pipeline.

The published notebooks may keep the rendered summary tables so readers can see
the results without running the pipeline. Do not render raw flow tables,
`false_positive_events.csv`, `passive_events.csv`, or endpoint columns from
`notebook_bip324_candidates.csv`, because those files can include local IPs,
peer IPs, timestamps, and capture-specific details.

## Example result

For the included sample Warnet data, `notebook_validation.csv` reports the
number of predicted events, ground-truth events, true positives, false
positives, false negatives, precision, recall, and F1 for each detection case.

## Reproducibility

Keep the input capture, logs, `ip-map.txt`, `metadata.json`, the analysis
command, and the matching output directory.

When the input comes from `bip324-traffic-lab`, `metadata.json` records the seed
used to reproduce generated payloads, parameters, and pseudo-random choices.
Exact PCAP bytes can still vary because packet timing depends on Kubernetes
scheduling.
