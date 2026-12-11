import json
from pathlib import Path
from typing import Any
from collections import Counter, defaultdict
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field

from .build_flows import BidirectionalFlowBuilder
from .detect_passive import PassiveMetadataDetector
from .models import (
    DatasetSummary,
    Direction,
    EvaluationRow,
    FalsePositiveEvent,
    Flow,
    FlowFeatures,
    IpIdentity,
    IpIdentityRole,
    LogEvent,
    LogEventType,
    PacketRecord,
    PassiveEvent,
    PassiveEventType,
    PassiveSegmentEvidence,
    PassiveTimelineBucket,
    TcpFingerprint,
    TransportProtocol,
)
from .read_bitcoin_logs import BitcoinCoreLogReader
from .read_ip_map import WarnetIpMapReader
from .read_pcap import PcapFileReader
from .validate_predictions import PredictionValidator
from .write_reports import ReportWriter


MAINNET_NO_LOG_THRESHOLDS = {
    "block_arrival_min_bytes": 1_500_000,
    "compact_block_min_bytes": 24_000,
    "large_transaction_min_bytes": 2_800,
    "peer_discovery_min_bytes": 232,
}
PASSIVE_THRESHOLDS = {
    "warnet": {
        "block_arrival_min_bytes": 389,
        "compact_block_min_bytes": 269,
        "large_transaction_min_bytes": 811,
        "peer_discovery_min_bytes": None,
    },
    "mainnet": {
        **MAINNET_NO_LOG_THRESHOLDS,
        "peer_discovery_min_bytes": None,
    },
    "custom": {
        **MAINNET_NO_LOG_THRESHOLDS,
        "peer_discovery_min_bytes": None,
    },
}


class DatasetConfig(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)

    name: str
    pcap_path: Path
    log_paths: list[Path]
    ip_map_path: Path | None = None
    metadata_path: Path | None = None
    analysis_profile: str = "warnet"
    event_flow_scope: str = "bip324-handshake"
    bitcoin_port_filter: bool = False


class DatasetResult(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)

    config: DatasetConfig
    flow_features: list[FlowFeatures]
    tcp_fingerprints: list[TcpFingerprint] = Field(default_factory=list)
    passive_events: list[PassiveEvent]
    passive_timeline: list[PassiveTimelineBucket] = Field(default_factory=list)
    passive_segments: list[PassiveSegmentEvidence] = Field(default_factory=list)
    log_events: list[LogEvent]
    evaluation: list[EvaluationRow]
    false_positive_events: list[FalsePositiveEvent]
    ip_identities: dict[str, IpIdentity]
    metadata: dict[str, Any] = Field(default_factory=dict)
    pcap_start_time: float | None = None
    pcap_end_time: float | None = None
    log_start_time: float | None = None
    log_end_time: float | None = None
    validation_start_time: float | None = None
    validation_end_time: float | None = None
    block_arrival_min_bytes: int | None = None
    compact_block_min_bytes: int | None = None
    large_transaction_min_bytes: int | None = None
    peer_discovery_min_bytes: int | None = None


class AnalysisPipeline:
    def __init__(self, output_dir: str | Path = "results") -> None:
        self.output_dir = Path(output_dir)

    def run(self, datasets: list[DatasetConfig]) -> list[DatasetResult]:
        results = [self.run_dataset(config) for config in datasets]
        self.export(results)
        return results

    def run_dataset(self, config: DatasetConfig) -> DatasetResult:
        packets = self._read_packets(config)
        pcap_start, pcap_end = self._time_bounds(packets)
        ip_identities = WarnetIpMapReader().parse(config.ip_map_path)
        scoped_flows = self._build_scoped_flows(packets, ip_identities)
        if config.bitcoin_port_filter:
            scoped_flows = self._filter_flows_by_bitcoin_port(scoped_flows, config.analysis_profile)
        passive_thresholds = PASSIVE_THRESHOLDS.get(config.analysis_profile, PASSIVE_THRESHOLDS["custom"])
        block_arrival_min_bytes = passive_thresholds["block_arrival_min_bytes"]
        compact_block_min_bytes = passive_thresholds["compact_block_min_bytes"]
        large_transaction_min_bytes = passive_thresholds["large_transaction_min_bytes"]
        peer_discovery_min_bytes = passive_thresholds["peer_discovery_min_bytes"]
        features, passive_events, passive_timeline, passive_segments = self._detect_passive_events(
            config.name,
            config.analysis_profile,
            config.event_flow_scope,
            scoped_flows,
            block_arrival_min_bytes,
            compact_block_min_bytes,
            large_transaction_min_bytes,
            peer_discovery_min_bytes,
        )
        tcp_fingerprints = self._tcp_fingerprints(config.name, scoped_flows)
        log_events = BitcoinCoreLogReader().parse_many(config.name, config.log_paths)
        log_start, log_end = self._time_bounds(log_events)
        validation_start, validation_end = self._overlap_window(pcap_start, pcap_end, log_start, log_end)
        metadata = self._read_metadata(config.metadata_path)
        bitcoin_flow_ids = self._bitcoin_flow_ids(features, ip_identities) if ip_identities else None
        evaluator = PredictionValidator(config.analysis_profile)
        evaluation, false_positive_events = self._validate_passive_events(
            evaluator,
            config.name,
            passive_events,
            log_events,
            features,
            ip_identities,
            bitcoin_flow_ids,
            validation_start,
            validation_end,
            large_transaction_min_bytes,
        )
        return DatasetResult(
            config=config,
            flow_features=features,
            tcp_fingerprints=tcp_fingerprints,
            passive_events=passive_events,
            passive_timeline=passive_timeline,
            passive_segments=passive_segments,
            log_events=log_events,
            evaluation=evaluation,
            false_positive_events=false_positive_events,
            ip_identities=ip_identities,
            metadata=metadata,
            pcap_start_time=pcap_start,
            pcap_end_time=pcap_end,
            log_start_time=log_start,
            log_end_time=log_end,
            validation_start_time=validation_start,
            validation_end_time=validation_end,
            block_arrival_min_bytes=block_arrival_min_bytes,
            compact_block_min_bytes=compact_block_min_bytes,
            large_transaction_min_bytes=large_transaction_min_bytes,
            peer_discovery_min_bytes=peer_discovery_min_bytes,
        )

    @staticmethod
    def _read_packets(config: DatasetConfig) -> list[PacketRecord]:
        return list(PcapFileReader(config.pcap_path).packets())

    @classmethod
    def _build_scoped_flows(
        cls,
        packets: list[PacketRecord],
        ip_identities: dict[str, IpIdentity],
    ) -> list[Flow]:
        flows = BidirectionalFlowBuilder().build(packets)
        return cls._scope_flows_to_lab(flows, ip_identities)

    @staticmethod
    def _detect_passive_events(
        dataset: str,
        analysis_profile: str,
        event_flow_scope: str,
        flows: list[Flow],
        block_arrival_min_bytes: int | None,
        compact_block_min_bytes: int | None,
        large_transaction_min_bytes: int | None,
        peer_discovery_min_bytes: int | None,
    ) -> tuple[
        list[FlowFeatures],
        list[PassiveEvent],
        list[PassiveTimelineBucket],
        list[PassiveSegmentEvidence],
    ]:
        return PassiveMetadataDetector(
            dataset,
            block_arrival_min_bytes=block_arrival_min_bytes,
            compact_block_min_bytes=compact_block_min_bytes,
            large_transaction_min_bytes=large_transaction_min_bytes,
            peer_discovery_min_bytes=peer_discovery_min_bytes,
            peer_discovery_max_elapsed_seconds=None if analysis_profile == "mainnet" else 15.0,
            event_flow_scope=event_flow_scope,
        ).analyze(flows)

    @classmethod
    def _validate_passive_events(
        cls,
        validator: PredictionValidator,
        dataset: str,
        passive_events: list[PassiveEvent],
        log_events: list[LogEvent],
        features: list[FlowFeatures],
        ip_identities: dict[str, IpIdentity],
        bitcoin_flow_ids: set[str] | None,
        validation_start: float | None,
        validation_end: float | None,
        large_transaction_min_bytes: int | None,
    ) -> tuple[list[EvaluationRow], list[FalsePositiveEvent]]:
        if not log_events or validation_start is None or validation_end is None:
            return [], []
        evaluation = validator.evaluate(
            dataset,
            passive_events,
            log_events,
            bitcoin_flow_ids,
            validation_start,
            validation_end,
            large_transaction_min_bytes,
        )
        false_positive_events = cls._false_positive_events(
            validator,
            passive_events,
            log_events,
            features,
            ip_identities,
            bitcoin_flow_ids,
            validation_start,
            validation_end,
            large_transaction_min_bytes,
        )
        return evaluation, false_positive_events

    @staticmethod
    def _scope_flows_to_lab(flows: list[Flow], ip_identities: dict[str, IpIdentity]) -> list[Flow]:
        """Keep every observed flow except traffic to or from the capture pod."""
        scoped: list[Flow] = []
        for flow in flows:
            endpoint_a_ip = flow.key[1][0]
            endpoint_b_ip = flow.key[2][0]
            identity_a = ip_identities.get(endpoint_a_ip)
            identity_b = ip_identities.get(endpoint_b_ip)
            if (identity_a is not None and identity_a.role == IpIdentityRole.SNIFFER) or (
                identity_b is not None and identity_b.role == IpIdentityRole.SNIFFER
            ):
                continue
            scoped.append(flow)
        return scoped

    @staticmethod
    def _filter_flows_by_bitcoin_port(flows: list[Flow], analysis_profile: str) -> list[Flow]:
        bitcoin_port = AnalysisPipeline._bitcoin_port_for_profile(analysis_profile)
        return [
            flow
            for flow in flows
            if flow.protocol == TransportProtocol.TCP
            and (flow.endpoint_a[1] == bitcoin_port or flow.endpoint_b[1] == bitcoin_port)
        ]

    @staticmethod
    def _tcp_fingerprints(dataset: str, flows: list[Flow]) -> list[TcpFingerprint]:
        rows: list[TcpFingerprint] = []
        for flow in flows:
            if flow.protocol != TransportProtocol.TCP:
                continue
            flow_id = BidirectionalFlowBuilder.id_for_flow(flow)
            syn_ack = next(
                (
                    packet for packet in flow.packets
                    if (packet.tcp_flags & 0x12) == 0x12
                ),
                None,
            )
            syn = next(
                (
                    packet for packet in flow.packets
                    if (packet.tcp_flags & 0x02) and not (packet.tcp_flags & 0x10)
                ),
                None,
            )
            packet = syn_ack or syn
            if packet is None:
                continue
            observed_packet = "syn_ack" if packet is syn_ack else "syn"
            ttl = packet.ip_ttl if packet.ip_version == 4 else packet.ipv6_hop_limit
            ttl_bucket = AnalysisPipeline._ttl_bucket(ttl)
            options_signature = ",".join(packet.tcp_options)
            signature = "|".join(
                [
                    f"ip{packet.ip_version}",
                    f"ttl={ttl_bucket}",
                    f"win={packet.tcp_window_size}",
                    f"ws={packet.tcp_window_scale}",
                    f"mss={packet.tcp_mss}",
                    f"opts={options_signature}",
                    f"df={packet.ip_dont_fragment}",
                ]
            )
            os_guess, confidence = AnalysisPipeline._os_guess(packet, ttl_bucket)
            rows.append(
                TcpFingerprint(
                    dataset=dataset,
                    flow_id=flow_id,
                    key=flow.key,
                    observed_packet=observed_packet,
                    packet_timestamp=packet.timestamp,
                    fingerprint_source=(
                        "remote_responder_syn_ack" if observed_packet == "syn_ack" else "initiator_syn"
                    ),
                    inferred_remote_endpoint=f"{packet.src_ip}:{packet.src_port}",
                    inferred_remote_ip=packet.src_ip,
                    inferred_remote_port=packet.src_port,
                    ip_version=packet.ip_version,
                    initial_ttl=ttl,
                    inferred_ttl_bucket=ttl_bucket,
                    tcp_window_size=packet.tcp_window_size,
                    tcp_window_scale=packet.tcp_window_scale,
                    tcp_mss=packet.tcp_mss,
                    tcp_options=packet.tcp_options,
                    tcp_options_signature=options_signature,
                    tcp_sack_permitted=packet.tcp_sack_permitted,
                    tcp_timestamp_present=packet.tcp_timestamp_present,
                    ip_dont_fragment=packet.ip_dont_fragment,
                    ip_more_fragments=packet.ip_more_fragments,
                    ip_fragment_offset=packet.ip_fragment_offset,
                    signature=signature,
                    os_family_guess=os_guess,
                    os_guess_confidence=confidence,
                )
            )
        return rows

    @staticmethod
    def _ttl_bucket(ttl: int | None) -> str | None:
        if ttl is None:
            return None
        for bucket in (32, 64, 128, 255):
            if ttl <= bucket:
                return str(bucket)
        return ">255"

    @staticmethod
    def _os_guess(packet: PacketRecord, ttl_bucket: str | None) -> tuple[str, str]:
        options = packet.tcp_options
        option_names = [option.split(":", 1)[0] for option in options]
        if ttl_bucket == "128":
            return "windows-like", "low"
        if ttl_bucket == "64":
            if option_names[:4] == ["mss", "sackok", "ts", "nop"] or "ts" in option_names:
                return "linux-like", "low"
            return "unix-like", "low"
        if ttl_bucket == "255":
            return "bsd/macos-like", "low"
        return "unknown", "none"

    @staticmethod
    def _bitcoin_port_for_profile(analysis_profile: str) -> int:
        return 8333 if analysis_profile == "mainnet" else 18444

    def export(self, results: list[DatasetResult]) -> None:
        exporter = ReportWriter(self.output_dir)
        all_features = [feature for result in results for feature in result.flow_features]
        all_tcp_fingerprints = [fingerprint for result in results for fingerprint in result.tcp_fingerprints]
        all_events = [event for result in results for event in result.passive_events]
        all_timeline = [bucket for result in results for bucket in result.passive_timeline]
        all_segments = [segment for result in results for segment in result.passive_segments]
        all_logs = [event for result in results for event in result.log_events]
        all_eval = [row for result in results for row in result.evaluation]
        all_false_positives = [event for result in results for event in result.false_positive_events]

        exporter.write_csv("flow_features.csv", all_features)
        exporter.write_csv("tcp_fingerprints.csv", all_tcp_fingerprints)
        exporter.write_csv("passive_events.csv", all_events)
        exporter.write_csv("passive_timeline.csv", all_timeline)
        exporter.write_csv("passive_segments.csv", all_segments)
        exporter.write_csv("log_events.csv", all_logs)
        exporter.write_csv("evaluation.csv", all_eval)
        exporter.write_csv("false_positive_events.csv", all_false_positives)
        exporter.write_json(
            "summary.json",
            {
                "datasets": [self._summary_for_result(result) for result in results]
            },
        )
        self._export_notebook_tables(exporter, results)

    @staticmethod
    def _export_notebook_tables(exporter: ReportWriter, results: list[DatasetResult]) -> None:
        summaries = [AnalysisPipeline._summary_for_result(result) for result in results]
        exporter.write_csv(
            "notebook_dataset_scope.csv",
            summaries,
            fieldnames=[
                "name",
                "analysis_profile",
                "event_flow_scope",
                "bitcoin_port_filter",
                "bitcoin_port",
                "flow_count",
                "candidate_flow_count",
                "passive_event_count",
                "log_event_count",
                "false_positive_event_count",
                "simulation_seed",
                "block_arrival_min_bytes",
                "compact_block_min_bytes",
                "large_transaction_min_bytes",
                "peer_discovery_min_bytes",
            ],
        )
        exporter.write_csv(
            "notebook_validation.csv",
            [
                {
                    "dataset": row.dataset,
                    "event": AnalysisPipeline._event_label(row.event_type),
                    "predicted": row.predicted_count,
                    "ground_truth": row.ground_truth_count,
                    "true_positive": row.true_positive,
                    "false_positive": row.false_positive,
                    "false_negative": row.false_negative,
                    "precision": row.precision,
                    "recall": row.recall,
                    "f1": row.f1,
                }
                for result in results
                for row in result.evaluation
            ],
            fieldnames=[
                "dataset",
                "event",
                "predicted",
                "ground_truth",
                "true_positive",
                "false_positive",
                "false_negative",
                "precision",
                "recall",
                "f1",
            ],
        )
        exporter.write_csv(
            "notebook_detection_scope_comparison.csv",
            AnalysisPipeline._detection_scope_comparison(results),
            fieldnames=[
                "dataset",
                "event",
                "mode",
                "predicted",
                "ground_truth",
                "true_positive",
                "false_positive",
                "false_negative",
                "precision",
                "recall",
                "f1",
            ],
        )
        exporter.write_csv(
            "notebook_block_arrival_comparison.csv",
            [
                {
                    "dataset": row.dataset,
                    "mode": row.label,
                    "predicted": row.predicted_count,
                    "ground_truth": row.ground_truth_count,
                    "true_positive": row.true_positive,
                    "false_positive": row.false_positive,
                    "false_negative": row.false_negative,
                    "precision": row.precision,
                    "recall": row.recall,
                    "f1": row.f1,
                    "matching_window_seconds": row.matching_window_seconds,
                }
                for result in results
                for row in PredictionValidator(result.config.analysis_profile).block_arrival_comparison(
                    result.config.name,
                    result.passive_events,
                    result.log_events,
                    AnalysisPipeline._bitcoin_flow_ids(result.flow_features, result.ip_identities)
                    if result.ip_identities
                    else None,
                    result.validation_start_time,
                    result.validation_end_time,
                )
            ],
            fieldnames=[
                "dataset",
                "mode",
                "predicted",
                "ground_truth",
                "true_positive",
                "false_positive",
                "false_negative",
                "precision",
                "recall",
                "f1",
                "matching_window_seconds",
            ],
        )
        exporter.write_csv(
            "notebook_false_positive_noise.csv",
            AnalysisPipeline._false_positive_noise_summary(results),
            fieldnames=["dataset", "event", "confused_with", "possible_reason", "count"],
        )
        exporter.write_csv(
            "notebook_handshake_flow_confusion.csv",
            AnalysisPipeline._handshake_flow_confusion(results),
            fieldnames=[
                "dataset",
                "mode",
                "labeled_bitcoin_flows",
                "labeled_noise_flows",
                "true_positive",
                "false_positive",
                "false_negative",
                "true_negative",
                "precision",
                "recall",
                "f1",
                "false_positive_rate",
            ],
        )
        exporter.write_csv(
            "notebook_handshake_noise_breakdown.csv",
            AnalysisPipeline._handshake_noise_breakdown(results),
            fieldnames=[
                "dataset",
                "mode",
                "noise_type",
                "total_flows",
                "handshake_candidates",
                "false_positive_rate",
            ],
        )
        exporter.write_csv(
            "notebook_passive_summary.csv",
            AnalysisPipeline._passive_summary(results),
            fieldnames=["dataset", "event", "count"],
        )
        exporter.write_csv(
            "notebook_passive_timeseries.csv",
            AnalysisPipeline._passive_timeseries(results),
            fieldnames=["dataset", "event", "seconds_from_start", "count"],
        )
        exporter.write_csv(
            "notebook_bip324_candidates.csv",
            [
                {
                    "dataset": feature.dataset,
                    "flow_id": feature.flow_id,
                    "packet_count": feature.packet_count,
                    "payload_packet_count": feature.payload_packet_count,
                    "bip324_requirements_met": feature.bip324_requirements_met,
                    "bip324_requirements_total": feature.bip324_requirements_total,
                    "first_initial_flight_in_range": feature.bip324_first_initial_flight_in_range,
                    "second_initial_flight_in_range": feature.bip324_second_initial_flight_in_range,
                    "initial_flights_balanced": feature.bip324_initial_flights_balanced,
                    "entropy_is_high": feature.bip324_entropy_is_high,
                    "has_no_cleartext_hint": feature.bip324_has_no_cleartext_hint,
                    "endpoint_a": f"{feature.key[1][0]}:{feature.key[1][1]}",
                    "endpoint_b": f"{feature.key[2][0]}:{feature.key[2][1]}",
                }
                for result in results
                for feature in result.flow_features
                if feature.bitcoin_v2_candidate
            ],
            fieldnames=[
                "dataset",
                "flow_id",
                "packet_count",
                "payload_packet_count",
                "bip324_requirements_met",
                "bip324_requirements_total",
                "first_initial_flight_in_range",
                "second_initial_flight_in_range",
                "initial_flights_balanced",
                "entropy_is_high",
                "has_no_cleartext_hint",
                "endpoint_a",
                "endpoint_b",
            ],
        )
        exporter.write_csv(
            "notebook_tcp_fingerprints.csv",
            AnalysisPipeline._tcp_fingerprint_rows(results),
            fieldnames=[
                "dataset",
                "mode",
                "flow_id",
                "observed_packet",
                "packet_timestamp",
                "fingerprint_source",
                "inferred_remote_endpoint",
                "ip_version",
                "initial_ttl",
                "inferred_ttl_bucket",
                "tcp_window_size",
                "tcp_window_scale",
                "tcp_mss",
                "tcp_options_signature",
                "tcp_sack_permitted",
                "tcp_timestamp_present",
                "ip_dont_fragment",
                "signature",
                "os_family_guess",
                "os_guess_confidence",
                "caveat",
                "bitcoin_v2_candidate",
            ],
        )
        exporter.write_csv(
            "notebook_tcp_fingerprint_event_outcomes.csv",
            AnalysisPipeline._tcp_fingerprint_event_outcomes(results),
            fieldnames=[
                "dataset",
                "mode",
                "event",
                "signature",
                "os_family_guess",
                "predicted_events",
                "false_positive_events",
                "predicted_without_recorded_false_positive",
                "false_positive_rate",
                "note",
            ],
        )
        exporter.write_csv(
            "notebook_flow_timeline.csv",
            AnalysisPipeline._flow_timeline_rows(results),
            fieldnames=[
                "dataset",
                "mode",
                "flow_id",
                "scale_seconds",
                "seconds_from_flow_start",
                "phase",
                "direction",
                "observed_bytes",
                "packet_count",
                "burst_duration_seconds",
                "previous_bucket_gap_seconds",
                "burst_density_bytes_per_second",
            ],
        )
        exporter.write_csv(
            "notebook_segment_size_evidence.csv",
            AnalysisPipeline._segment_evidence_rows(results),
            fieldnames=[
                "dataset",
                "mode",
                "flow_id",
                "packet_index",
                "timestamp",
                "seconds_from_flow_start",
                "phase",
                "direction",
                "tcp_payload_len",
                "effective_payload_len",
                "retransmitted_bytes",
                "tcp_out_of_order",
                "tcp_sequence_number",
                "tcp_ack_number",
                "tcp_flags",
                "previous_segment_gap_seconds",
                "paper_size_candidates",
                "inventory_vector_count",
                "is_exact_size_evidence",
                "limitations",
            ],
        )
        exporter.write_csv(
            "notebook_capture_quality.csv",
            AnalysisPipeline._capture_quality_rows(results),
            fieldnames=[
                "dataset",
                "mode",
                "tcp_session_count",
                "captured_payload_segments",
                "segments_with_retransmitted_overlap",
                "retransmitted_bytes_excluded",
                "out_of_order_or_partial_overlap_segments",
                "note",
            ],
        )
        exporter.write_csv(
            "notebook_paper_size_validation.csv",
            AnalysisPipeline._paper_size_validation_rows(results),
            fieldnames=[
                "dataset",
                "mode",
                "size_candidate",
                "compatible_message_types",
                "matching_window_seconds",
                "predicted_count",
                "ground_truth_count",
                "true_positive",
                "false_positive",
                "false_negative",
                "precision",
                "recall",
                "f1",
                "caveat",
            ],
        )
        exporter.write_csv(
            "notebook_event_evidence.csv",
            AnalysisPipeline._event_evidence_rows(results),
            fieldnames=[
                "dataset",
                "mode",
                "event",
                "flow_id",
                "timestamp",
                "direction",
                "observed_bytes",
                "signal_strength",
                "confidence",
                "window_seconds",
                "evidence",
                "limitations",
                "threshold",
                "temporal_support_flow_count",
                "supporting_flow_count",
                "observed_flow_count",
                "propagation_score",
                "propagation_confidence",
                "causal_delays_seconds",
                "timing_likelihood_score",
                "size_coherence_score",
                "precursor_support_score",
                "independent_support_score",
                "score_method",
                "inv_bytes",
                "getdata_bytes",
                "estimated_tx_bytes",
                "inv_to_getdata_seconds",
                "getdata_to_tx_seconds",
            ],
        )
        exporter.write_csv(
            "notebook_inv_announcements.csv",
            AnalysisPipeline._inv_announcement_rows(results),
            fieldnames=[
                "dataset",
                "mode",
                "flow_id",
                "timestamp",
                "observed_bytes",
                "estimated_inventory_items",
                "matched_inv_log_bytes",
                "matched_inventory_items",
                "inventory_item_error",
            ],
        )
        exporter.write_csv(
            "notebook_transaction_relay_exchange.csv",
            AnalysisPipeline._transaction_relay_exchange_rows(results),
            fieldnames=[
                "dataset",
                "mode",
                "flow_id",
                "timestamp",
                "estimated_tx_bytes",
                "matched_tx_log_bytes",
                "tx_size_error_bytes",
                "tx_size_error_ratio",
                "inv_bytes",
                "getdata_bytes",
                "inv_to_getdata_seconds",
                "getdata_to_tx_seconds",
            ],
        )
        exporter.write_csv(
            "notebook_mainnet_handshake_peer_summary.csv",
            AnalysisPipeline._mainnet_handshake_peer_summary(results),
            fieldnames=[
                "dataset",
                "mode",
                "inferred_node_ips",
                "total_remote_ips",
                "candidate_remote_ips",
                "handshake_candidate_ip_coverage",
                "total_tcp_flows",
                "candidate_tcp_flows",
                "handshake_candidate_flow_rate",
            ],
        )
        exporter.write_csv(
            "notebook_mainnet_handshake_peer_details.csv",
            AnalysisPipeline._mainnet_handshake_peer_details(results),
            fieldnames=[
                "dataset",
                "mode",
                "inferred_node_ips",
                "remote_ip",
                "total_flows",
                "candidate_flows",
                "has_handshake_candidate",
                "candidate_flow_ids",
            ],
        )

    @staticmethod
    def _false_positive_noise_summary(results: list[DatasetResult]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for result in results:
            detailed = AnalysisPipeline._false_positive_detail_counts(result)
            for evaluation in result.evaluation:
                remaining = evaluation.false_positive
                if remaining <= 0:
                    continue
                event = AnalysisPipeline._event_label(evaluation.event_type)
                entries = detailed.get(event) or [(
                    "unknown",
                    "False positives were counted by validation, but no detailed example was available.",
                    remaining,
                )]
                for target, reason, count in entries[:3]:
                    if remaining <= 0:
                        break
                    displayed_count = min(count, remaining)
                    rows.append({
                        "dataset": result.config.name,
                        "event": event,
                        "confused_with": target,
                        "possible_reason": reason,
                        "count": displayed_count,
                    })
                    remaining -= displayed_count
        if rows:
            return rows
        return [
            {
                "dataset": result.config.name,
                "event": "No false positives",
                "confused_with": "none",
                "possible_reason": "No false-positive events in this dataset.",
                "count": 0,
            }
            for result in results
        ]

    @staticmethod
    def _handshake_flow_confusion(results: list[DatasetResult]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for result in results:
            if not result.ip_identities:
                continue
            true_positive = false_positive = false_negative = true_negative = 0
            for feature in result.flow_features:
                expected = AnalysisPipeline._handshake_flow_class(feature, result.ip_identities)
                if expected is None:
                    continue
                predicted = feature.bitcoin_v2_candidate
                if expected and predicted:
                    true_positive += 1
                elif expected:
                    false_negative += 1
                elif predicted:
                    false_positive += 1
                else:
                    true_negative += 1
            labeled_bitcoin = true_positive + false_negative
            labeled_noise = false_positive + true_negative
            precision = true_positive / (true_positive + false_positive) if true_positive + false_positive else 0.0
            recall = true_positive / labeled_bitcoin if labeled_bitcoin else 0.0
            f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
            rows.append({
                "dataset": AnalysisPipeline._comparison_base_name(result.config.name),
                "mode": AnalysisPipeline._comparison_mode(result.config) or result.config.event_flow_scope,
                "labeled_bitcoin_flows": labeled_bitcoin,
                "labeled_noise_flows": labeled_noise,
                "true_positive": true_positive,
                "false_positive": false_positive,
                "false_negative": false_negative,
                "true_negative": true_negative,
                "precision": precision,
                "recall": recall,
                "f1": f1,
                "false_positive_rate": false_positive / labeled_noise if labeled_noise else 0.0,
            })
        return rows

    @staticmethod
    def _handshake_noise_breakdown(results: list[DatasetResult]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for result in results:
            if not result.ip_identities:
                continue
            counts: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "candidates": 0})
            for feature in result.flow_features:
                labels = AnalysisPipeline._feature_noise_labels(feature, result.ip_identities)
                for label in labels:
                    counts[label]["total"] += 1
                    if feature.bitcoin_v2_candidate:
                        counts[label]["candidates"] += 1
            for label, count in sorted(counts.items()):
                rows.append({
                    "dataset": AnalysisPipeline._comparison_base_name(result.config.name),
                    "mode": AnalysisPipeline._comparison_mode(result.config) or result.config.event_flow_scope,
                    "noise_type": label,
                    "total_flows": count["total"],
                    "handshake_candidates": count["candidates"],
                    "false_positive_rate": count["candidates"] / count["total"] if count["total"] else 0.0,
                })
        return rows

    @staticmethod
    def _handshake_flow_class(
        feature: FlowFeatures,
        ip_identities: dict[str, IpIdentity],
    ) -> bool | None:
        identities = [
            ip_identities.get(feature.key[1][0]),
            ip_identities.get(feature.key[2][0]),
        ]
        bitcoin_roles = {IpIdentityRole.BITCOIN_MINER, IpIdentityRole.BITCOIN_NODE}
        if any(identity and identity.role in bitcoin_roles for identity in identities):
            return True
        if any(identity and identity.role == IpIdentityRole.NOISE for identity in identities):
            return False
        return None

    @staticmethod
    def _feature_noise_labels(
        feature: FlowFeatures,
        ip_identities: dict[str, IpIdentity],
    ) -> set[str]:
        labels = {
            AnalysisPipeline._noise_label(ip_identities.get(ip))
            for ip in (feature.key[1][0], feature.key[2][0])
        }
        labels.discard(None)
        return labels

    @staticmethod
    def _detection_scope_comparison(results: list[DatasetResult]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for result in results:
            mode = AnalysisPipeline._comparison_mode(result.config)
            if mode is None:
                continue
            dataset = AnalysisPipeline._comparison_base_name(result.config.name)
            for evaluation in result.evaluation:
                rows.append({
                    "dataset": dataset,
                    "event": AnalysisPipeline._event_label(evaluation.event_type),
                    "mode": mode,
                    "predicted": evaluation.predicted_count,
                    "ground_truth": evaluation.ground_truth_count,
                    "true_positive": evaluation.true_positive,
                    "false_positive": evaluation.false_positive,
                    "false_negative": evaluation.false_negative,
                    "precision": evaluation.precision,
                    "recall": evaluation.recall,
                    "f1": evaluation.f1,
                })
        return rows

    @staticmethod
    def _comparison_mode(config: DatasetConfig) -> str | None:
        if config.event_flow_scope == "all-flows" and not config.bitcoin_port_filter:
            return "all flows"
        if config.event_flow_scope == "all-flows" and config.bitcoin_port_filter:
            return "bitcoin port"
        if config.event_flow_scope == "bip324-handshake" and not config.bitcoin_port_filter:
            return "BIP324 handshake filter"
        return None

    @staticmethod
    def _comparison_base_name(name: str) -> str:
        for suffix in ("-all-flows", "-bitcoin-port", "-bip324-handshake"):
            if name.endswith(suffix):
                return name.removesuffix(suffix)
        return name

    @staticmethod
    def _false_positive_detail_counts(result: DatasetResult) -> dict[str, list[tuple[str, str, int]]]:
        counts = Counter(
            (
                AnalysisPipeline._event_label(event.event_type),
                AnalysisPipeline._confusion_target(event),
                event.possible_confusion_reason,
            )
            for event in result.false_positive_events
        )
        grouped: dict[str, list[tuple[str, str, int]]] = defaultdict(list)
        for (event, target, reason), count in counts.most_common():
            grouped[event].append((target, reason, count))
        return grouped

    @staticmethod
    def _confusion_target(event: FalsePositiveEvent) -> str:
        if event.confused_with_noise:
            return event.confused_with_noise
        roles = {
            str(role)
            for role in (event.endpoint_a_role, event.endpoint_b_role)
            if role is not None
        }
        names = {
            name
            for name in (event.endpoint_a_name, event.endpoint_b_name)
            if name
        }
        if any("bitcoin" in role for role in roles):
            return "Bitcoin flow without matching log event"
        if names:
            return " + ".join(sorted(names))
        return "unknown or external flow"

    @staticmethod
    def _passive_summary(results: list[DatasetResult]) -> list[dict[str, Any]]:
        counts = Counter(
            (event.dataset, AnalysisPipeline._event_label(event.event_type))
            for result in results
            for event in result.passive_events
            if AnalysisPipeline._in_validation_window(event.timestamp, result)
        )
        return [
            {"dataset": dataset, "event": event, "count": count}
            for (dataset, event), count in counts.most_common()
        ]

    @staticmethod
    def _passive_timeseries(results: list[DatasetResult], bin_seconds: int = 30) -> list[dict[str, Any]]:
        bins: dict[tuple[str, str, int], int] = defaultdict(int)
        starts = {result.config.name: result.validation_start_time or result.pcap_start_time or 0.0 for result in results}
        for result in results:
            start = starts[result.config.name]
            for event in result.passive_events:
                if not AnalysisPipeline._in_validation_window(event.timestamp, result):
                    continue
                bin_index = int((event.timestamp - start) // bin_seconds)
                bins[(event.dataset, AnalysisPipeline._event_label(event.event_type), bin_index)] += 1
        return [
            {
                "dataset": dataset,
                "event": event,
                "seconds_from_start": bin_index * bin_seconds,
                "count": count,
            }
            for (dataset, event, bin_index), count in sorted(bins.items())
        ]

    @staticmethod
    def _flow_timeline_rows(results: list[DatasetResult]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for result in results:
            mode = AnalysisPipeline._comparison_mode(result.config) or result.config.event_flow_scope
            for bucket in result.passive_timeline:
                if not AnalysisPipeline._in_validation_window(bucket.timestamp, result):
                    continue
                if bucket.scale_seconds not in {0.25, 1.0}:
                    continue
                rows.append({
                    "dataset": AnalysisPipeline._comparison_base_name(result.config.name),
                    "mode": mode,
                    "flow_id": bucket.flow_id,
                    "scale_seconds": bucket.scale_seconds,
                    "seconds_from_flow_start": round(bucket.seconds_from_flow_start, 3),
                    "phase": bucket.phase,
                    "direction": str(bucket.direction),
                    "observed_bytes": bucket.observed_bytes,
                    "packet_count": bucket.packet_count,
                    "burst_duration_seconds": round(bucket.burst_duration_seconds, 6),
                    "previous_bucket_gap_seconds": (
                        round(bucket.previous_bucket_gap_seconds, 6)
                        if bucket.previous_bucket_gap_seconds is not None
                        else None
                    ),
                    "burst_density_bytes_per_second": round(bucket.burst_density_bytes_per_second, 2),
                })
        return rows

    @staticmethod
    def _segment_evidence_rows(results: list[DatasetResult]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for result in results:
            mode = AnalysisPipeline._comparison_mode(result.config) or result.config.event_flow_scope
            for segment in result.passive_segments:
                if not AnalysisPipeline._in_validation_window(segment.timestamp, result):
                    continue
                rows.append(
                    {
                        "dataset": segment.dataset,
                        "mode": mode,
                        "flow_id": segment.flow_id,
                        "packet_index": segment.packet_index,
                        "timestamp": AnalysisPipeline._iso_time(segment.timestamp),
                        "seconds_from_flow_start": round(segment.seconds_from_flow_start, 6),
                        "phase": segment.phase,
                        "direction": str(segment.direction),
                        "tcp_payload_len": segment.tcp_payload_len,
                        "effective_payload_len": segment.effective_payload_len,
                        "retransmitted_bytes": segment.retransmitted_bytes,
                        "tcp_out_of_order": segment.tcp_out_of_order,
                        "tcp_sequence_number": segment.tcp_sequence_number,
                        "tcp_ack_number": segment.tcp_ack_number,
                        "tcp_flags": segment.tcp_flags,
                        "previous_segment_gap_seconds": (
                            round(segment.previous_segment_gap_seconds, 6)
                            if segment.previous_segment_gap_seconds is not None
                            else None
                        ),
                        "paper_size_candidates": ",".join(segment.paper_size_candidates),
                        "inventory_vector_count": segment.inventory_vector_count,
                        "is_exact_size_evidence": segment.is_exact_size_evidence,
                        "limitations": segment.limitations,
                    }
                )
        return rows

    @staticmethod
    def _capture_quality_rows(results: list[DatasetResult]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for result in results:
            segments = result.passive_segments
            capture_interface = (
                result.metadata.get("passive_capture_profile", {}).get("interface")
                or "unknown"
            )
            rows.append(
                {
                    "dataset": AnalysisPipeline._comparison_base_name(result.config.name),
                    "mode": AnalysisPipeline._comparison_mode(result.config) or result.config.event_flow_scope,
                    "tcp_session_count": len(result.flow_features),
                    "captured_payload_segments": len(segments),
                    "segments_with_retransmitted_overlap": sum(
                        segment.retransmitted_bytes > 0 for segment in segments
                    ),
                    "retransmitted_bytes_excluded": sum(
                        segment.retransmitted_bytes for segment in segments
                    ),
                    "out_of_order_or_partial_overlap_segments": sum(
                        segment.tcp_out_of_order for segment in segments
                    ),
                    "note": (
                        "Overlap may be a real TCP retransmission or duplicate observation from "
                        f"capture interface {capture_interface}; excluded bytes are not counted "
                        "twice in bursts."
                    ),
                }
            )
        return rows

    @staticmethod
    def _paper_size_validation_rows(results: list[DatasetResult]) -> list[dict[str, Any]]:
        candidate_messages = {
            "ping_or_pong": {"ping", "pong"},
            "inv_or_getdata": {"inv", "getdata"},
            "headers_one_header": {"headers"},
            "version_common_size": {"version"},
            "tx_common_size_prior": {"tx"},
        }
        window = 0.1
        rows: list[dict[str, Any]] = []
        for result in results:
            if not result.log_events or result.validation_start_time is None or result.validation_end_time is None:
                continue
            mode = AnalysisPipeline._comparison_mode(result.config) or result.config.event_flow_scope
            for candidate, message_types in candidate_messages.items():
                predictions = sorted(
                    (
                        segment
                        for segment in result.passive_segments
                        if segment.is_exact_size_evidence
                        and candidate in segment.paper_size_candidates
                        and AnalysisPipeline._in_validation_window(segment.timestamp, result)
                    ),
                    key=lambda segment: segment.timestamp,
                )
                truth = sorted(
                    (
                        event
                        for event in result.log_events
                        if event.message_type in message_types
                        and AnalysisPipeline._in_validation_window(event.timestamp, result)
                    ),
                    key=lambda event: event.timestamp,
                )
                used_truth: set[int] = set()
                true_positive = 0
                for prediction in predictions:
                    matches = [
                        (abs(event.timestamp - prediction.timestamp), index)
                        for index, event in enumerate(truth)
                        if index not in used_truth
                        and abs(event.timestamp - prediction.timestamp) <= window
                    ]
                    if not matches:
                        continue
                    _, matched_index = min(matches)
                    used_truth.add(matched_index)
                    true_positive += 1
                false_positive = len(predictions) - true_positive
                false_negative = len(truth) - true_positive
                precision = true_positive / len(predictions) if predictions else 0.0
                recall = true_positive / len(truth) if truth else 0.0
                f1 = (
                    2 * precision * recall / (precision + recall)
                    if precision + recall
                    else 0.0
                )
                rows.append(
                    {
                        "dataset": AnalysisPipeline._comparison_base_name(result.config.name),
                        "mode": mode,
                        "size_candidate": candidate,
                        "compatible_message_types": ",".join(sorted(message_types)),
                        "matching_window_seconds": window,
                        "predicted_count": len(predictions),
                        "ground_truth_count": len(truth),
                        "true_positive": true_positive,
                        "false_positive": false_positive,
                        "false_negative": false_negative,
                        "precision": precision,
                        "recall": recall,
                        "f1": f1,
                        "caveat": (
                            "Warnet logs contain sender and receiver observations; this strict temporal "
                            "comparison is complementary and is not directly comparable to the paper's "
                            "outgoing-PING experiment."
                        ),
                    }
                )
        return rows

    @staticmethod
    def _tcp_fingerprint_rows(results: list[DatasetResult]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for result in results:
            mode = AnalysisPipeline._comparison_mode(result.config) or result.config.event_flow_scope
            candidate_flow_ids = {
                feature.flow_id
                for feature in result.flow_features
                if feature.bitcoin_v2_candidate
            }
            for fingerprint in result.tcp_fingerprints:
                rows.append({
                    "dataset": AnalysisPipeline._comparison_base_name(result.config.name),
                    "mode": mode,
                    "flow_id": fingerprint.flow_id,
                    "observed_packet": fingerprint.observed_packet,
                    "packet_timestamp": (
                        AnalysisPipeline._iso_time(fingerprint.packet_timestamp)
                        if fingerprint.packet_timestamp is not None
                        else None
                    ),
                    "fingerprint_source": fingerprint.fingerprint_source,
                    "inferred_remote_endpoint": fingerprint.inferred_remote_endpoint,
                    "ip_version": fingerprint.ip_version,
                    "initial_ttl": fingerprint.initial_ttl,
                    "inferred_ttl_bucket": fingerprint.inferred_ttl_bucket,
                    "tcp_window_size": fingerprint.tcp_window_size,
                    "tcp_window_scale": fingerprint.tcp_window_scale,
                    "tcp_mss": fingerprint.tcp_mss,
                    "tcp_options_signature": fingerprint.tcp_options_signature,
                    "tcp_sack_permitted": fingerprint.tcp_sack_permitted,
                    "tcp_timestamp_present": fingerprint.tcp_timestamp_present,
                    "ip_dont_fragment": fingerprint.ip_dont_fragment,
                    "signature": fingerprint.signature,
                    "os_family_guess": fingerprint.os_family_guess,
                    "os_guess_confidence": fingerprint.os_guess_confidence,
                    "caveat": fingerprint.caveat,
                    "bitcoin_v2_candidate": fingerprint.flow_id in candidate_flow_ids,
                })
        return rows

    @staticmethod
    def _tcp_fingerprint_event_outcomes(results: list[DatasetResult]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for result in results:
            mode = AnalysisPipeline._comparison_mode(result.config) or result.config.event_flow_scope
            fingerprints = {fingerprint.flow_id: fingerprint for fingerprint in result.tcp_fingerprints}
            false_positive_counts = Counter(
                (event.event_type, event.flow_id)
                for event in result.false_positive_events
            )
            counts: dict[tuple[str, str, str], dict[str, Any]] = {}
            for event in result.passive_events:
                if not AnalysisPipeline._in_validation_window(event.timestamp, result):
                    continue
                fingerprint = fingerprints.get(event.flow_id)
                if fingerprint is None:
                    continue
                event_label = AnalysisPipeline._event_label(event.event_type)
                key = (event_label, fingerprint.signature, fingerprint.os_family_guess)
                row = counts.setdefault(
                    key,
                    {
                        "predicted_events": 0,
                        "false_positive_events": 0,
                    },
                )
                row["predicted_events"] += 1
                fp_key = (event.event_type, event.flow_id)
                if false_positive_counts[fp_key] > 0:
                    row["false_positive_events"] += 1
                    false_positive_counts[fp_key] -= 1
            for (event_label, signature, os_guess), count_row in sorted(counts.items()):
                predicted = count_row["predicted_events"]
                false_positive = count_row["false_positive_events"]
                rows.append({
                    "dataset": AnalysisPipeline._comparison_base_name(result.config.name),
                    "mode": mode,
                    "event": event_label,
                    "signature": signature,
                    "os_family_guess": os_guess,
                    "predicted_events": predicted,
                    "false_positive_events": false_positive,
                    "predicted_without_recorded_false_positive": predicted - false_positive,
                    "false_positive_rate": false_positive / predicted if predicted else 0.0,
                    "note": (
                        "This table correlates passive TCP/IP signatures with recorded false positives. "
                        "Non-FP predictions are not guaranteed true positives unless validation matched them."
                    ),
                })
        return rows

    @staticmethod
    def _event_evidence_rows(results: list[DatasetResult]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for result in results:
            mode = AnalysisPipeline._comparison_mode(result.config) or result.config.event_flow_scope
            for event in result.passive_events:
                if not AnalysisPipeline._in_validation_window(event.timestamp, result):
                    continue
                details = event.details
                rows.append({
                    "dataset": AnalysisPipeline._comparison_base_name(result.config.name),
                    "mode": mode,
                    "event": AnalysisPipeline._event_label(event.event_type),
                    "flow_id": event.flow_id,
                    "timestamp": AnalysisPipeline._iso_time(event.timestamp),
                    "direction": str(event.direction),
                    "observed_bytes": event.observed_bytes,
                    "signal_strength": event.signal_strength,
                    "confidence": event.confidence,
                    "window_seconds": event.window_seconds,
                    "evidence": details.get("evidence"),
                    "limitations": details.get("limitations"),
                    "threshold": details.get("threshold"),
                    "temporal_support_flow_count": details.get("temporal_support_flow_count"),
                    "supporting_flow_count": details.get("supporting_flow_count"),
                    "observed_flow_count": details.get("observed_flow_count"),
                    "propagation_score": details.get("propagation_score"),
                    "propagation_confidence": details.get("propagation_confidence"),
                    "causal_delays_seconds": details.get("causal_delays_seconds"),
                    "timing_likelihood_score": details.get("timing_likelihood_score"),
                    "size_coherence_score": details.get("size_coherence_score"),
                    "precursor_support_score": details.get("precursor_support_score"),
                    "independent_support_score": details.get("independent_support_score"),
                    "score_method": details.get("score_method"),
                    "inv_bytes": details.get("inv_bytes"),
                    "getdata_bytes": details.get("getdata_bytes"),
                    "estimated_tx_bytes": details.get("estimated_tx_bytes"),
                    "inv_to_getdata_seconds": details.get("inv_to_getdata_seconds"),
                    "getdata_to_tx_seconds": details.get("getdata_to_tx_seconds"),
                })
        return rows

    @staticmethod
    def _transaction_relay_exchange_rows(results: list[DatasetResult]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for result in results:
            mode = AnalysisPipeline._comparison_mode(result.config) or result.config.event_flow_scope
            truth = PredictionValidator(result.config.analysis_profile)._transaction_relay_exchange_truth(
                result.log_events
            )
            available_truth = list(truth)
            for event in result.passive_events:
                if str(event.event_type) != "transaction_relay_exchange_candidate":
                    continue
                details = event.details
                estimated_tx_bytes = int(details.get("estimated_tx_bytes", event.observed_bytes) or 0)
                matched_truth = AnalysisPipeline._closest_truth_event(
                    event.timestamp,
                    available_truth,
                    PredictionValidator.WINDOWS[PassiveEventType.TRANSACTION_RELAY_EXCHANGE],
                )
                matched_tx_bytes = matched_truth.message_size if matched_truth else None
                if matched_truth in available_truth:
                    available_truth.remove(matched_truth)
                error_bytes = (
                    abs(estimated_tx_bytes - matched_tx_bytes)
                    if matched_tx_bytes is not None
                    else None
                )
                rows.append({
                    "dataset": AnalysisPipeline._comparison_base_name(result.config.name),
                    "mode": mode,
                    "flow_id": event.flow_id,
                    "timestamp": AnalysisPipeline._iso_time(event.timestamp),
                    "estimated_tx_bytes": estimated_tx_bytes,
                    "matched_tx_log_bytes": matched_tx_bytes,
                    "tx_size_error_bytes": error_bytes,
                    "tx_size_error_ratio": (
                        error_bytes / matched_tx_bytes
                        if error_bytes is not None and matched_tx_bytes
                        else None
                    ),
                    "inv_bytes": details.get("inv_bytes"),
                    "getdata_bytes": details.get("getdata_bytes"),
                    "inv_to_getdata_seconds": details.get("inv_to_getdata_seconds"),
                    "getdata_to_tx_seconds": details.get("getdata_to_tx_seconds"),
                })
        return rows

    @staticmethod
    def _inv_announcement_rows(results: list[DatasetResult]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for result in results:
            mode = AnalysisPipeline._comparison_mode(result.config) or result.config.event_flow_scope
            truth = PredictionValidator(result.config.analysis_profile)._inv_announcement_truth(result.log_events)
            available_truth = list(truth)
            for event in result.passive_events:
                if event.event_type != PassiveEventType.INV_ANNOUNCEMENT:
                    continue
                matched_truth = AnalysisPipeline._closest_truth_event(
                    event.timestamp,
                    available_truth,
                    PredictionValidator.WINDOWS[PassiveEventType.INV_ANNOUNCEMENT],
                )
                matched_bytes = matched_truth.message_size if matched_truth else None
                if matched_truth in available_truth:
                    available_truth.remove(matched_truth)
                estimated_items = AnalysisPipeline._estimated_inventory_items(event.observed_bytes)
                matched_items = (
                    AnalysisPipeline._estimated_inventory_items(matched_bytes)
                    if matched_bytes is not None
                    else None
                )
                rows.append({
                    "dataset": AnalysisPipeline._comparison_base_name(result.config.name),
                    "mode": mode,
                    "flow_id": event.flow_id,
                    "timestamp": AnalysisPipeline._iso_time(event.timestamp),
                    "observed_bytes": event.observed_bytes,
                    "estimated_inventory_items": estimated_items,
                    "matched_inv_log_bytes": matched_bytes,
                    "matched_inventory_items": matched_items,
                    "inventory_item_error": (
                        abs(estimated_items - matched_items)
                        if matched_items is not None
                        else None
                    ),
                })
        return rows

    @staticmethod
    def _estimated_inventory_items(message_bytes: int) -> int:
        return max(1, round(max(0, message_bytes - 1) / 36))

    @staticmethod
    def _closest_truth_event(timestamp: float, truth: list[LogEvent], window: float) -> LogEvent | None:
        candidates = [
            event
            for event in truth
            if abs(event.timestamp - timestamp) <= window
        ]
        if not candidates:
            return None
        return min(candidates, key=lambda event: abs(event.timestamp - timestamp))

    @staticmethod
    def _mainnet_handshake_peer_summary(results: list[DatasetResult]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for result in results:
            if result.config.analysis_profile != "mainnet":
                continue
            remote_counts = AnalysisPipeline._mainnet_remote_ip_counts(result.flow_features)
            if not remote_counts:
                continue
            node_ips = AnalysisPipeline._inferred_node_ips(result.flow_features)
            candidate_remote_ips = {
                remote_ip
                for remote_ip, counts in remote_counts.items()
                if counts["candidate_flows"] > 0
            }
            total_tcp_flows = sum(counts["total_flows"] for counts in remote_counts.values())
            candidate_tcp_flows = sum(counts["candidate_flows"] for counts in remote_counts.values())
            total_remote_ips = len(remote_counts)
            rows.append({
                "dataset": AnalysisPipeline._comparison_base_name(result.config.name),
                "mode": AnalysisPipeline._comparison_mode(result.config) or result.config.event_flow_scope,
                "inferred_node_ips": ";".join(node_ips),
                "total_remote_ips": total_remote_ips,
                "candidate_remote_ips": len(candidate_remote_ips),
                "handshake_candidate_ip_coverage": (
                    len(candidate_remote_ips) / total_remote_ips if total_remote_ips else 0.0
                ),
                "total_tcp_flows": total_tcp_flows,
                "candidate_tcp_flows": candidate_tcp_flows,
                "handshake_candidate_flow_rate": (
                    candidate_tcp_flows / total_tcp_flows if total_tcp_flows else 0.0
                ),
            })
        return rows

    @staticmethod
    def _mainnet_handshake_peer_details(results: list[DatasetResult]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for result in results:
            if result.config.analysis_profile != "mainnet":
                continue
            node_ips = AnalysisPipeline._inferred_node_ips(result.flow_features)
            remote_counts = AnalysisPipeline._mainnet_remote_ip_counts(result.flow_features)
            for remote_ip, counts in sorted(remote_counts.items()):
                candidate_flow_ids = sorted(counts["candidate_flow_ids"])
                rows.append({
                    "dataset": AnalysisPipeline._comparison_base_name(result.config.name),
                    "mode": AnalysisPipeline._comparison_mode(result.config) or result.config.event_flow_scope,
                    "inferred_node_ips": ";".join(node_ips),
                    "remote_ip": remote_ip,
                    "total_flows": counts["total_flows"],
                    "candidate_flows": counts["candidate_flows"],
                    "has_handshake_candidate": counts["candidate_flows"] > 0,
                    "candidate_flow_ids": ";".join(candidate_flow_ids[:10]),
                })
        return rows

    @staticmethod
    def _inferred_node_ips(features: list[FlowFeatures]) -> list[str]:
        peer_sets: dict[str, set[str]] = defaultdict(set)
        flow_counts: Counter[str] = Counter()
        for feature in features:
            if feature.key[0] != TransportProtocol.TCP:
                continue
            endpoint_a, endpoint_b = feature.key[1], feature.key[2]
            peer_sets[endpoint_a[0]].add(endpoint_b[0])
            peer_sets[endpoint_b[0]].add(endpoint_a[0])
            flow_counts[endpoint_a[0]] += 1
            flow_counts[endpoint_b[0]] += 1
        if not peer_sets:
            return []
        max_peer_count = max(len(peers) for peers in peer_sets.values())
        minimum_peer_count = max(10, round(max_peer_count * 0.10))
        candidates = [
            ip
            for ip, peers in peer_sets.items()
            if len(peers) >= minimum_peer_count
        ]
        if not candidates:
            candidates = [max(peer_sets, key=lambda ip: len(peer_sets[ip]))]
        return sorted(
            candidates,
            key=lambda ip: (len(peer_sets[ip]), flow_counts[ip], ip),
            reverse=True,
        )

    @staticmethod
    def _mainnet_remote_ip_counts(features: list[FlowFeatures]) -> dict[str, dict[str, Any]]:
        node_ips = set(AnalysisPipeline._inferred_node_ips(features))
        if not node_ips:
            return {}
        remote_counts: dict[str, dict[str, Any]] = defaultdict(
            lambda: {"total_flows": 0, "candidate_flows": 0, "candidate_flow_ids": set()}
        )
        for feature in features:
            if feature.key[0] != TransportProtocol.TCP:
                continue
            endpoint_a, endpoint_b = feature.key[1], feature.key[2]
            if endpoint_a[0] in node_ips and endpoint_b[0] in node_ips:
                continue
            if endpoint_a[0] in node_ips:
                remote_ip = endpoint_b[0]
            elif endpoint_b[0] in node_ips:
                remote_ip = endpoint_a[0]
            else:
                continue
            remote_counts[remote_ip]["total_flows"] += 1
            if feature.bitcoin_v2_candidate:
                remote_counts[remote_ip]["candidate_flows"] += 1
                remote_counts[remote_ip]["candidate_flow_ids"].add(feature.flow_id)
        return remote_counts

    @staticmethod
    def _event_label(event_type: str) -> str:
        return {
            "bip324_handshake_candidate": "BIP324 handshake",
            "block_arrival_candidate": "Block arrival",
            "compact_block_candidate": "Compact block arrival",
            "block_propagation_wave_candidate": "Block propagation wave",
            "large_transaction_candidate": "Large transaction",
            "inv_announcement_candidate": "INV announcement",
            "inventory_like_candidate": "Inventory-like burst",
            "request_like_candidate": "Request-like burst",
            "tx_like_candidate": "TX-like burst",
            "transaction_relay_exchange_candidate": "Transaction relay exchange",
            "peer_discovery_response_candidate": "Address response",
        }.get(str(event_type), str(event_type))

    @staticmethod
    def _in_validation_window(timestamp: float, result: DatasetResult) -> bool:
        start = result.validation_start_time
        end = result.validation_end_time
        if start is None or end is None:
            return True
        return start <= timestamp <= end

    @staticmethod
    def _iso_time(timestamp: float) -> str:
        return datetime.fromtimestamp(timestamp, tz=UTC).isoformat().replace("+00:00", "Z")

    @staticmethod
    def _false_positive_events(
        evaluator: PredictionValidator,
        passive_events: list[PassiveEvent],
        log_events: list[LogEvent],
        features: list[FlowFeatures],
        ip_identities: dict[str, IpIdentity],
        bitcoin_flow_ids: set[str] | None,
        validation_start: float | None,
        validation_end: float | None,
        large_transaction_min_bytes: int | None,
    ) -> list[FalsePositiveEvent]:
        features_by_flow_id = {feature.flow_id: feature for feature in features}
        rows: list[FalsePositiveEvent] = []
        for event, reason, window in evaluator.false_positive_predictions(
            passive_events,
            log_events,
            bitcoin_flow_ids,
            validation_start,
            validation_end,
            large_transaction_min_bytes,
        ):
            feature = features_by_flow_id.get(event.flow_id)
            if feature is None:
                continue
            endpoint_a = feature.key[1]
            endpoint_b = feature.key[2]
            identity_a = ip_identities.get(endpoint_a[0])
            identity_b = ip_identities.get(endpoint_b[0])
            confused_with_noise = AnalysisPipeline._confused_with_noise(identity_a, identity_b)
            rows.append(
                FalsePositiveEvent(
                    dataset=event.dataset,
                    event_type=event.event_type,
                    flow_id=event.flow_id,
                    timestamp=event.timestamp,
                    direction=event.direction,
                    observed_bytes=event.observed_bytes,
                    signal_strength=event.signal_strength,
                    reason=reason,
                    confused_with_noise=confused_with_noise,
                    possible_confusion_reason=AnalysisPipeline._possible_confusion_reason(
                        event.event_type,
                        reason,
                        confused_with_noise,
                    ),
                    matching_window_seconds=window,
                    endpoint_a_ip=endpoint_a[0],
                    endpoint_a_port=endpoint_a[1],
                    endpoint_a_name=identity_a.name if identity_a else None,
                    endpoint_a_role=identity_a.role if identity_a else None,
                    endpoint_b_ip=endpoint_b[0],
                    endpoint_b_port=endpoint_b[1],
                    endpoint_b_name=identity_b.name if identity_b else None,
                    endpoint_b_role=identity_b.role if identity_b else None,
                )
            )
        return rows

    @staticmethod
    def _confused_with_noise(identity_a: IpIdentity | None, identity_b: IpIdentity | None) -> str | None:
        labels = {
            AnalysisPipeline._noise_label(identity)
            for identity in (identity_a, identity_b)
            if identity and identity.role == IpIdentityRole.NOISE
        }
        labels.discard(None)
        if not labels:
            return None
        return " + ".join(sorted(labels))

    @staticmethod
    def _noise_label(identity: IpIdentity | None) -> str | None:
        if identity is None:
            return None
        name = identity.name.lower()
        if "noise-obfs4-" in name:
            return "obfs4 noise"
        if "noise-tor-" in name:
            return "Tor noise"
        if "noise-torrent-" in name:
            return "BitTorrent noise"
        if "noise-https-" in name:
            return "HTTPS noise"
        if "noise-http-" in name:
            return "HTTP noise"
        if "noise-streaming-" in name:
            return "streaming noise"
        if identity.role == IpIdentityRole.NOISE:
            return "unclassified noise"
        return None

    @staticmethod
    def _possible_confusion_reason(
        event_type: str,
        reason: str,
        confused_with_noise: str | None,
    ) -> str:
        if confused_with_noise:
            if event_type == "bip324_handshake_candidate":
                return "encrypted session setup matched the BIP324 handshake-size pattern"
            if event_type == "block_arrival_candidate":
                return "noise burst crossed the block-arrival byte threshold"
            if event_type == "compact_block_candidate":
                return "noise burst had a compact-block-like size"
            if event_type == "large_transaction_candidate":
                return "noise burst matched the run-specific large-transaction byte range"
            if event_type == "inv_announcement_candidate":
                return "small burst matched an INV-sized inventory announcement"
            if event_type == "transaction_relay_exchange_candidate":
                return "small request-response bursts were followed by a transaction-sized burst"
            if event_type == "peer_discovery_response_candidate":
                return "small early-session burst matched an address-response pattern"
            return "non-Bitcoin noise matched a passive detector heuristic"
        if reason == "no_ground_truth_match_in_window":
            return "Bitcoin-shaped traffic had no matching Bitcoin Core log event in the validation window"
        return "non-Bitcoin flow matched a passive detector heuristic"

    @staticmethod
    def _summary_for_result(result: DatasetResult) -> DatasetSummary:
        return DatasetSummary(
            name=result.config.name,
            analysis_profile=result.config.analysis_profile,
            event_flow_scope=result.config.event_flow_scope,
            bitcoin_port_filter=result.config.bitcoin_port_filter,
            bitcoin_port=AnalysisPipeline._bitcoin_port_for_profile(result.config.analysis_profile)
            if result.config.bitcoin_port_filter
            else None,
            pcap_path=str(result.config.pcap_path),
            log_paths=[str(path) for path in result.config.log_paths],
            ip_map_path=str(result.config.ip_map_path) if result.config.ip_map_path else None,
            metadata_path=str(result.config.metadata_path) if result.config.metadata_path else None,
            simulation_seed=AnalysisPipeline._metadata_seed(result.metadata),
            validation_available=bool(result.log_events),
            flow_count=len(result.flow_features),
            candidate_flow_count=sum(1 for item in result.flow_features if item.bitcoin_v2_candidate),
            passive_event_count=len(result.passive_events),
            log_event_count=len(result.log_events),
            false_positive_event_count=len(result.false_positive_events),
            block_arrival_min_bytes=result.block_arrival_min_bytes,
            compact_block_min_bytes=result.compact_block_min_bytes,
            large_transaction_min_bytes=result.large_transaction_min_bytes,
            peer_discovery_min_bytes=result.peer_discovery_min_bytes,
            pcap_start_time=result.pcap_start_time,
            pcap_end_time=result.pcap_end_time,
            log_start_time=result.log_start_time,
            log_end_time=result.log_end_time,
            validation_start_time=result.validation_start_time,
            validation_end_time=result.validation_end_time,
        )

    @staticmethod
    def _read_metadata(path: Path | None) -> dict[str, Any]:
        if path is None or not path.exists():
            return {}
        return json.loads(path.read_text(encoding="utf-8"))

    @staticmethod
    def _metadata_seed(metadata: dict[str, Any]) -> str | None:
        seed = metadata.get("seed")
        return str(seed) if seed is not None else None

    @staticmethod
    def _bitcoin_flow_ids(features: list[FlowFeatures], ip_identities: dict[str, IpIdentity]) -> set[str]:
        flow_ids: set[str] = set()
        bitcoin_roles = {IpIdentityRole.BITCOIN_MINER, IpIdentityRole.BITCOIN_NODE}
        for feature in features:
            endpoint_a = feature.key[1]
            endpoint_b = feature.key[2]
            identities = [ip_identities.get(endpoint_a[0]), ip_identities.get(endpoint_b[0])]
            if any(identity and identity.role in bitcoin_roles for identity in identities):
                flow_ids.add(feature.flow_id)
        return flow_ids

    @staticmethod
    def _time_bounds(items) -> tuple[float | None, float | None]:
        timestamps = [item.timestamp for item in items]
        if not timestamps:
            return None, None
        return min(timestamps), max(timestamps)

    @staticmethod
    def _overlap_window(
        pcap_start: float | None,
        pcap_end: float | None,
        log_start: float | None,
        log_end: float | None,
    ) -> tuple[float | None, float | None]:
        if None in {pcap_start, pcap_end, log_start, log_end}:
            return None, None
        start = max(pcap_start, log_start)
        end = min(pcap_end, log_end)
        if start > end:
            return None, None
        return start, end


def discover_default_datasets(root: str | Path = ".") -> list[DatasetConfig]:
    root = Path(root)
    datasets: list[DatasetConfig] = []

    datasets.extend(discover_warnet_datasets(_default_warnet_dir(root)))
    return datasets


def discover_warnet_datasets(data_dir: str | Path) -> list[DatasetConfig]:
    data_dir = Path(data_dir)
    if not data_dir.exists():
        return []

    run_dirs = sorted(path for path in data_dir.glob("run-*") if path.is_dir())
    if not run_dirs and _pcaps_in(data_dir):
        run_dirs = [data_dir]

    datasets: list[DatasetConfig] = []
    for run_dir in run_dirs:
        pcaps = _pcaps_in(run_dir)
        logs = _logs_in(run_dir)
        if not pcaps or not logs:
            continue
        pcap = _preferred_pcap(pcaps)
        ip_map = run_dir / "ip-map.txt"
        metadata = run_dir / "metadata.json"
        datasets.append(
            DatasetConfig(
                name=run_dir.name,
                pcap_path=pcap,
                log_paths=logs,
                ip_map_path=ip_map if ip_map.exists() else None,
                metadata_path=metadata if metadata.exists() else None,
                analysis_profile="warnet",
            )
        )
    return datasets


def discover_directory_datasets(
    data_dir: str | Path,
    pcap_glob: str = "*.pcap",
    log_glob: str = "auto",
    dataset_prefix: str | None = None,
    analysis_profile: str = "warnet",
) -> list[DatasetConfig]:
    data_dir = Path(data_dir)
    pcaps = _pcaps_in(data_dir) if pcap_glob == "auto" else sorted(data_dir.glob(pcap_glob))
    logs = _logs_in(data_dir) if log_glob == "auto" else sorted(data_dir.glob(log_glob))
    prefix = dataset_prefix or data_dir.name

    datasets: list[DatasetConfig] = []
    for idx, pcap in enumerate(pcaps, start=1):
        if len(pcaps) == 1:
            paired_logs = logs
            name = prefix
        else:
            paired_logs = _paired_mainnet_logs(pcap, logs)
            name = f"{prefix}-{idx}-{_capture_stem(pcap)}"
        datasets.append(
            DatasetConfig(
                name=name,
                pcap_path=pcap,
                log_paths=paired_logs,
                ip_map_path=_ip_map_for_pcap(pcap),
                metadata_path=_metadata_for_pcap(pcap),
                analysis_profile=analysis_profile,
            )
        )
    return datasets


def _default_warnet_dir(root: Path) -> Path:
    return root / "data_to_analysis"


def _pcaps_in(directory: Path) -> list[Path]:
    return sorted([
        *directory.glob("*.pcap"),
        *directory.glob("*.pcapng"),
        *directory.glob("*.pcap.gz"),
        *directory.glob("*.pcapng.gz"),
    ])


def _logs_in(directory: Path) -> list[Path]:
    return sorted({*directory.glob("*-debug.log"), *directory.glob("debug*.log")})


def _preferred_pcap(pcaps: list[Path]) -> Path:
    for pcap in pcaps:
        if pcap.name == "isp-capture.pcap":
            return pcap
    return pcaps[0]


def _paired_mainnet_logs(pcap: Path, logs: list[Path]) -> list[Path]:
    if not logs:
        return []
    suffix = _capture_stem(pcap).removeprefix("captura_p2p_v2")
    expected = f"debug{suffix}.log" if suffix else "debug.log"
    for log in logs:
        if log.name == expected:
            return [log]
    return []


def _metadata_for_pcap(pcap: Path) -> Path | None:
    metadata = pcap.parent / "metadata.json"
    return metadata if metadata.exists() else None


def _ip_map_for_pcap(pcap: Path) -> Path | None:
    ip_map = pcap.parent / "ip-map.txt"
    return ip_map if ip_map.exists() else None


def _capture_stem(pcap: Path) -> str:
    name = pcap.name
    for suffix in (".pcap.gz", ".pcapng.gz", ".pcap", ".pcapng"):
        if name.endswith(suffix):
            return name.removesuffix(suffix)
    return pcap.stem
