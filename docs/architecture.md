# Historical analysis: code boundaries

The entry point `run_analysis.py` delegates to `p2p324_analysis.cli`.
`pipeline.py` discovers datasets and coordinates the existing stages:

| Module | Responsibility |
| --- | --- |
| `read_pcap.py` | Parse passive captures |
| `build_flows.py` | Sessions, retransmission handling, directional timelines |
| `detect_passive.py` | Heuristic candidates, without reading Core logs |
| `read_bitcoin_logs.py`, `read_ip_map.py` | Optional validation metadata |
| `validate_predictions.py` | Compare heuristic candidates with logged activity |
| `write_reports.py` | CSV/JSON reports |
| `models.py` | Shared typed records |

The old project may export passive timelines for reproducibility. That format is
supported as a legacy import by ML; the current ML extractor does not call this
package, execute its scripts, or import its heuristic detector.

There is deliberately no new model training here. Updating heuristics would be a
separate research comparison, not a silent change to existing ML ground truth.
The notebooks and data paths are kept unchanged so previous results can be opened.
