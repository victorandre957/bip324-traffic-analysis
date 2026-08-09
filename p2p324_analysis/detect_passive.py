import hashlib
import math
from collections import Counter, defaultdict

from .build_flows import BidirectionalFlowBuilder
from .models import (
    Direction,
    Flow,
    FlowFeatures,
    PacketRecord,
    PassiveAnalysisConfig,
    PassiveEvent,
    PassiveEventType,
    PassiveSegmentEvidence,
    PassiveTimelineBucket,
    TransportProtocol,
)


class PassiveMetadataDetector:
    HIGH_ENTROPY_MIN_BITS = 5.2
    MAX_INITIAL_FLIGHT_RATIO = 8
    TIMELINE_SCALES_SECONDS = (0.1, 0.25, 1.0)
    BLOCK_WAVE_WINDOW_SECONDS = 6.0
    BLOCK_PROPAGATION_DECAY_SECONDS = 1.5
    BLOCK_WAVE_MIN_SCORE = 0.52
    TRANSACTION_SEQUENCE_WINDOW_SECONDS = 8.0

    def __init__(
        self,
        dataset: str,
        flow_window_seconds: float = 1.0,
        block_arrival_min_bytes: int | None = None,
        compact_block_min_bytes: int | None = None,
        large_transaction_min_bytes: int | None = None,
        peer_discovery_min_bytes: int | None = None,
        peer_discovery_max_elapsed_seconds: float | None = 15.0,
        bip324_required_checks: int = 5,
        event_flow_scope: str = "bip324-handshake",
    ) -> None:
        self.config = PassiveAnalysisConfig(
            dataset=dataset,
            event_flow_scope=event_flow_scope,
            flow_window_seconds=flow_window_seconds,
            block_arrival_min_bytes=block_arrival_min_bytes,
            compact_block_min_bytes=compact_block_min_bytes,
            large_transaction_min_bytes=large_transaction_min_bytes,
            peer_discovery_min_bytes=peer_discovery_min_bytes,
            peer_discovery_max_elapsed_seconds=peer_discovery_max_elapsed_seconds,
            bip324_required_checks=bip324_required_checks,
        )

    def analyze(
        self,
        flows: list[Flow],
    ) -> tuple[
        list[FlowFeatures],
        list[PassiveEvent],
        list[PassiveTimelineBucket],
        list[PassiveSegmentEvidence],
    ]:
        features = [self.extract_features(flow) for flow in flows]
        candidate_ids = {feature.flow_id for feature in features if feature.bitcoin_v2_candidate}
        observation_groups = self._mirrored_flow_groups(flows, features)
        events: list[PassiveEvent] = []
        timeline: list[PassiveTimelineBucket] = []
        segment_evidence: list[PassiveSegmentEvidence] = []
        for flow, feature in zip(flows, features):
            if self.config.event_flow_scope == "all-flows" or feature.flow_id in candidate_ids:
                flow_timeline = self.timeline_buckets(flow, feature.flow_id)
                flow_segments = self.segment_evidence(flow, feature.flow_id)
                timeline.extend(flow_timeline)
                segment_evidence.extend(flow_segments)
                events.extend(self.detect_events(flow, feature.flow_id, flow_timeline, flow_segments))
        events = self._apply_temporal_context(events, observation_groups)
        return features, events, timeline, segment_evidence

    @staticmethod
    def _mirrored_flow_groups(
        flows: list[Flow],
        features: list[FlowFeatures],
    ) -> dict[str, str]:
        """Collapse duplicate observations of one TCP exchange across a NAT/service hop.

        The grouping uses only timing and observed TCP payload lengths. It intentionally
        does not consult Kubernetes identities, the IP map, metadata, or Bitcoin logs.
        """
        by_signature: dict[tuple[object, ...], list[str]] = defaultdict(list)
        for flow, feature in zip(flows, features):
            signature = (
                str(flow.protocol),
                round(flow.start_time * 20),
                feature.payload_packet_count,
            )
            by_signature[signature].append(feature.flow_id)

        groups: dict[str, str] = {}
        for signature, flow_ids in by_signature.items():
            if len(flow_ids) == 1:
                groups[flow_ids[0]] = flow_ids[0]
                continue
            digest = hashlib.sha1(repr(signature).encode("utf-8")).hexdigest()[:12]
            for flow_id in flow_ids:
                groups[flow_id] = f"mirrored-{digest}"
        return groups

    def extract_features(self, flow: Flow) -> FlowFeatures:
        flow_id = BidirectionalFlowBuilder.id_for_flow(flow)
        payload_packets = flow.payload_packets()
        bytes_by_direction: dict[Direction, int] = {Direction.A_TO_B: 0, Direction.B_TO_A: 0}
        first_payload: dict[Direction, int] = {Direction.A_TO_B: 0, Direction.B_TO_A: 0}

        for packet in payload_packets:
            direction = flow.direction(packet)
            bytes_by_direction[direction] += packet.effective_transport_payload_len
            if first_payload[direction] == 0:
                first_payload[direction] = packet.effective_transport_payload_len

        initial_flights = self._initial_flights(flow)
        first_payloads = self._first_payloads(flow)
        entropy = self._entropy(b"".join(packet.captured_payload_prefix for packet in payload_packets[:12]))
        cleartext_hint = self._cleartext_hint(payload_packets)
        checks = self._bip324_handshake_checks(flow, initial_flights, first_payloads, entropy, cleartext_hint)
        notes = self._check_notes(checks)
        garbage_a_to_b = self._estimated_handshake_garbage(initial_flights[Direction.A_TO_B])
        garbage_b_to_a = self._estimated_handshake_garbage(initial_flights[Direction.B_TO_A])

        return FlowFeatures(
            dataset=self.config.dataset,
            flow_id=flow_id,
            key=flow.key,
            start_time=flow.start_time,
            end_time=flow.end_time,
            duration_seconds=max(0.0, flow.end_time - flow.start_time),
            packet_count=len(flow.packets),
            payload_packet_count=len(payload_packets),
            bytes_total=bytes_by_direction[Direction.A_TO_B] + bytes_by_direction[Direction.B_TO_A],
            bytes_a_to_b=bytes_by_direction[Direction.A_TO_B],
            bytes_b_to_a=bytes_by_direction[Direction.B_TO_A],
            first_payload_a_to_b=first_payload[Direction.A_TO_B],
            first_payload_b_to_a=first_payload[Direction.B_TO_A],
            initial_flight_a_to_b=initial_flights[Direction.A_TO_B],
            initial_flight_b_to_a=initial_flights[Direction.B_TO_A],
            estimated_handshake_garbage_a_to_b=garbage_a_to_b,
            estimated_handshake_garbage_b_to_a=garbage_b_to_a,
            entropy_first_payloads=entropy,
            cleartext_hint=cleartext_hint,
            bip324_transport_is_tcp=checks["transport_is_tcp"],
            bip324_has_enough_payload_packets=checks["has_enough_payload_packets"],
            bip324_first_initial_flight_in_range=checks["first_initial_flight_in_range"],
            bip324_second_initial_flight_in_range=checks["second_initial_flight_in_range"],
            bip324_initial_flights_balanced=checks["initial_flights_balanced"],
            bip324_entropy_is_high=checks["entropy_is_high"],
            bip324_has_no_cleartext_hint=checks["has_no_cleartext_hint"],
            bip324_has_active_payload_exchange=checks["has_active_payload_exchange"],
            bip324_requirements_met=sum(checks.values()),
            bip324_requirements_total=len(checks),
            bitcoin_v2_candidate=self._is_bip324_candidate(checks),
            notes=notes,
        )

    def detect_events(
        self,
        flow: Flow,
        flow_id: str,
        timeline: list[PassiveTimelineBucket] | None = None,
        segment_evidence: list[PassiveSegmentEvidence] | None = None,
    ) -> list[PassiveEvent]:
        payload_packets = flow.payload_packets()
        if not payload_packets:
            return []

        buckets: dict[tuple[int, Direction], int] = defaultdict(int)
        start = flow.start_time
        for packet in payload_packets:
            bucket = int((packet.timestamp - start) / self.config.flow_window_seconds)
            buckets[(bucket, flow.direction(packet))] += packet.effective_transport_payload_len

        block_threshold = self._block_threshold(flow)
        compact_threshold = self._compact_block_threshold()
        large_tx_threshold = self._large_transaction_threshold()
        peer_discovery_threshold = self._peer_discovery_threshold()

        events: list[PassiveEvent] = []
        for (bucket, direction), observed_bytes in sorted(buckets.items()):
            timestamp = start + bucket * self.config.flow_window_seconds
            if observed_bytes >= block_threshold:
                events.append(
                    PassiveEvent(
                        dataset=self.config.dataset,
                        flow_id=flow_id,
                        timestamp=timestamp,
                        event_type=PassiveEventType.BLOCK_ARRIVAL,
                        signal_strength=min(1.0, observed_bytes / max(block_threshold, 1)),
                        direction=direction,
                        observed_bytes=observed_bytes,
                        window_seconds=self.config.flow_window_seconds,
                        details={
                            "threshold": block_threshold,
                            "evidence": "large directional burst in a BIP324-looking flow",
                            "limitations": "classified from passive byte timing only; encrypted message type is not visible",
                        },
                    )
                )
            if self._is_compact_block_candidate(observed_bytes, compact_threshold, large_tx_threshold):
                events.append(
                    self._bucket_event(
                        flow_id,
                        timestamp,
                        PassiveEventType.COMPACT_BLOCK_ARRIVAL,
                        direction,
                        observed_bytes,
                        compact_threshold,
                    )
                )
            if self._is_large_transaction_candidate(observed_bytes, large_tx_threshold, timestamp, start):
                events.append(
                    self._bucket_event(
                        flow_id,
                        timestamp,
                        PassiveEventType.LARGE_TRANSACTION,
                        direction,
                        observed_bytes,
                        large_tx_threshold,
                    )
                )
            if self._is_peer_discovery_candidate(observed_bytes, peer_discovery_threshold, timestamp, start):
                events.append(
                    self._bucket_event(
                        flow_id,
                        timestamp,
                        PassiveEventType.PEER_DISCOVERY_RESPONSE,
                        direction,
                        observed_bytes,
                        peer_discovery_threshold,
                    )
                )
        events.extend(
            self._transaction_relay_exchange_events(
                flow_id,
                start,
                buckets,
                large_tx_threshold,
                timeline or [],
                segment_evidence or [],
            )
        )

        handshake = self._handshake_event(flow, flow_id)
        if handshake is not None:
            events.insert(0, handshake)
        return events

    def segment_evidence(self, flow: Flow, flow_id: str) -> list[PassiveSegmentEvidence]:
        rows: list[PassiveSegmentEvidence] = []
        previous_by_direction: dict[Direction, float] = {}
        for packet in flow.captured_payload_packets():
            direction = flow.direction(packet)
            previous = previous_by_direction.get(direction)
            elapsed = max(0.0, packet.timestamp - flow.start_time)
            phase = self._phase(elapsed)
            candidates, inventory_count = self._paper_size_candidates(
                packet.transport_payload_len,
                phase,
            )
            rows.append(
                PassiveSegmentEvidence(
                    dataset=self.config.dataset,
                    flow_id=flow_id,
                    packet_index=packet.index,
                    timestamp=packet.timestamp,
                    seconds_from_flow_start=elapsed,
                    direction=direction,
                    tcp_payload_len=packet.transport_payload_len,
                    effective_payload_len=packet.effective_transport_payload_len,
                    retransmitted_bytes=packet.tcp_retransmitted_bytes,
                    tcp_out_of_order=packet.tcp_out_of_order,
                    tcp_sequence_number=packet.tcp_sequence_number,
                    tcp_ack_number=packet.tcp_ack_number,
                    tcp_flags=packet.tcp_flags,
                    previous_segment_gap_seconds=(
                        None if previous is None else max(0.0, packet.timestamp - previous)
                    ),
                    phase=phase,
                    paper_size_candidates=candidates,
                    inventory_vector_count=inventory_count,
                    is_exact_size_evidence=bool(candidates) and packet.tcp_retransmitted_bytes == 0,
                )
            )
            previous_by_direction[direction] = packet.timestamp
        return rows

    @staticmethod
    def _paper_size_candidates(payload_len: int, phase: str) -> tuple[list[str], int | None]:
        candidates: list[str] = []
        inventory_count = None
        if payload_len == 29:
            candidates.append("ping_or_pong")
        if payload_len >= 58:
            counts = [
                (payload_len - overhead) // 36
                for overhead in (22, 24)
                if payload_len - overhead >= 36 and (payload_len - overhead) % 36 == 0
            ]
            if counts and min(counts) <= 50_000:
                inventory_count = min(counts)
                candidates.append("inv_or_getdata")
        if payload_len == 103:
            candidates.append("headers_one_header")
        if payload_len == 135 and phase == "post_handshake_initial":
            candidates.append("version_common_size")
        if payload_len in {243, 244, 375} and phase == "steady_state":
            candidates.append("tx_common_size_prior")
        return candidates, inventory_count

    def timeline_buckets(self, flow: Flow, flow_id: str) -> list[PassiveTimelineBucket]:
        rows: list[PassiveTimelineBucket] = []
        for scale in self.TIMELINE_SCALES_SECONDS:
            grouped: dict[tuple[int, Direction], list[PacketRecord]] = defaultdict(list)
            for packet in flow.payload_packets():
                bucket = int((packet.timestamp - flow.start_time) / scale)
                grouped[(bucket, flow.direction(packet))].append(packet)
            previous_by_direction: dict[Direction, PassiveTimelineBucket] = {}
            for (bucket, direction), packets in sorted(grouped.items()):
                first_ts = min(packet.timestamp for packet in packets)
                last_ts = max(packet.timestamp for packet in packets)
                observed_bytes = sum(packet.effective_transport_payload_len for packet in packets)
                duration = max(0.0, last_ts - first_ts)
                previous = previous_by_direction.get(direction)
                gap = None if previous is None else max(0.0, first_ts - previous.last_packet_timestamp)
                phase = self._phase(first_ts - flow.start_time)
                row = PassiveTimelineBucket(
                    dataset=self.config.dataset,
                    flow_id=flow_id,
                    scale_seconds=scale,
                    bucket_index=bucket,
                    timestamp=flow.start_time + bucket * scale,
                    seconds_from_flow_start=flow.start_time + bucket * scale - flow.start_time,
                    direction=direction,
                    observed_bytes=observed_bytes,
                    packet_count=len(packets),
                    first_packet_timestamp=first_ts,
                    last_packet_timestamp=last_ts,
                    burst_duration_seconds=duration,
                    previous_bucket_gap_seconds=gap,
                    burst_density_bytes_per_second=observed_bytes / max(duration, scale, 0.001),
                    phase=phase,
                )
                rows.append(row)
                previous_by_direction[direction] = row
        return rows

    @staticmethod
    def _phase(seconds_from_flow_start: float) -> str:
        if seconds_from_flow_start < 1.0:
            return "handshake"
        if seconds_from_flow_start < 5.0:
            return "post_handshake_initial"
        return "steady_state"

    def _handshake_event(self, flow: Flow, flow_id: str) -> PassiveEvent | None:
        flights = self._initial_flights(flow)
        first_payloads = self._first_payloads(flow)
        payload_packets = flow.payload_packets()
        entropy = self._entropy(b"".join(packet.captured_payload_prefix for packet in payload_packets[:12]))
        cleartext_hint = self._cleartext_hint(payload_packets)
        checks = self._bip324_handshake_checks(flow, flights, first_payloads, entropy, cleartext_hint)
        if not self._is_bip324_candidate(checks):
            return None
        first = flights[Direction.A_TO_B]
        second = flights[Direction.B_TO_A]
        complete = checks["first_initial_flight_in_range"] and checks["second_initial_flight_in_range"]
        met = sum(checks.values())
        total = len(checks)
        return PassiveEvent(
            dataset=self.config.dataset,
            flow_id=flow_id,
            timestamp=flow.start_time,
            event_type=PassiveEventType.BIP324_HANDSHAKE,
            signal_strength=met / total,
            direction=Direction.BIDIRECTIONAL,
            observed_bytes=first + second,
            window_seconds=5.0,
            details={
                "requirements": checks,
                "requirements_met": met,
                "requirements_total": total,
                "initial_flight_a_to_b": first,
                "initial_flight_b_to_a": second,
                "ellswift_bytes": self.config.bip324_ellswift_bytes,
                "estimated_garbage_a_to_b": self._estimated_handshake_garbage(first),
                "estimated_garbage_b_to_a": self._estimated_handshake_garbage(second),
                "handshake_visibility": "complete" if complete else "partial_one_direction",
                "inferred_handshake_garbage": "present_or_zero_length_randomized",
            },
        )

    @staticmethod
    def _initial_flights(flow: Flow) -> dict[Direction, int]:
        payload_packets = flow.payload_packets()
        flights = {Direction.A_TO_B: 0, Direction.B_TO_A: 0}
        if not payload_packets:
            return flights

        first_direction = flow.direction(payload_packets[0])
        second_direction = Direction.B_TO_A if first_direction == Direction.A_TO_B else Direction.A_TO_B
        phase = first_direction
        for packet in payload_packets:
            direction = flow.direction(packet)
            if phase == first_direction:
                if direction != first_direction:
                    phase = second_direction
                else:
                    flights[direction] += packet.effective_transport_payload_len
                    continue
            if phase == second_direction:
                if direction != second_direction:
                    break
                flights[direction] += packet.effective_transport_payload_len
        return flights

    @staticmethod
    def _first_payloads(flow: Flow) -> dict[Direction, int]:
        first_payloads = {Direction.A_TO_B: 0, Direction.B_TO_A: 0}
        for packet in flow.payload_packets():
            direction = flow.direction(packet)
            if first_payloads[direction] == 0:
                first_payloads[direction] = packet.effective_transport_payload_len
        return first_payloads

    @staticmethod
    def _entropy(data: bytes) -> float:
        if not data:
            return 0.0
        counts = Counter(data)
        total = len(data)
        return -sum((count / total) * math.log2(count / total) for count in counts.values())

    @staticmethod
    def _cleartext_hint(payload_packets: list[PacketRecord]) -> str | None:
        prefixes = [packet.captured_payload_prefix for packet in payload_packets[:8] if packet.captured_payload_prefix]
        if not prefixes:
            return None
        first = prefixes[0]
        upper = first[:16].upper()
        if first.startswith(b"\x16\x03"):
            return "tls"
        if upper.startswith((b"GET ", b"POST ", b"HEAD ", b"PUT ", b"HTTP/")):
            return "http"
        if first[:4] in (bytes.fromhex("f9beb4d9"), bytes.fromhex("fabfb5da"), bytes.fromhex("0b110907")):
            return "bitcoin_v1_magic"
        ascii_ratio = sum(32 <= byte < 127 or byte in (9, 10, 13) for byte in first) / max(len(first), 1)
        if ascii_ratio > 0.85 and len(first) > 12:
            return "mostly_ascii"
        return None

    def _bip324_handshake_checks(
        self,
        flow: Flow,
        flights: dict[Direction, int],
        first_payloads: dict[Direction, int],
        entropy: float,
        cleartext_hint: str | None,
    ) -> dict[str, bool]:
        first = flights[Direction.A_TO_B]
        second = flights[Direction.B_TO_A]
        first_payload = first_payloads[Direction.A_TO_B]
        second_payload = first_payloads[Direction.B_TO_A]
        both_directions_have_flights = first > 0 and second > 0
        initial_flights_balanced = (
            both_directions_have_flights
            and max(first, second) / max(min(first, second), 1) <= self.MAX_INITIAL_FLIGHT_RATIO
        )
        payload_count = len(flow.payload_packets())
        return {
            "transport_is_tcp": flow.protocol == TransportProtocol.TCP,
            "has_enough_payload_packets": payload_count >= 2,
            "first_initial_flight_in_range": self._bip324_initial_flight_in_range(first)
            or self._bip324_initial_flight_in_range(first_payload),
            "second_initial_flight_in_range": self._bip324_initial_flight_in_range(second)
            or self._bip324_initial_flight_in_range(second_payload),
            "initial_flights_balanced": initial_flights_balanced,
            "entropy_is_high": entropy >= self.HIGH_ENTROPY_MIN_BITS,
            "has_no_cleartext_hint": cleartext_hint is None,
            "has_active_payload_exchange": payload_count >= 5,
        }

    def _is_bip324_candidate(self, checks: dict[str, bool]) -> bool:
        mandatory_checks = (
            checks["transport_is_tcp"],
            checks["has_enough_payload_packets"],
            checks["has_no_cleartext_hint"],
        )
        has_bip324_initial_flight = (
            checks["first_initial_flight_in_range"]
            or checks["second_initial_flight_in_range"]
        )
        return (
            all(mandatory_checks)
            and has_bip324_initial_flight
            and sum(checks.values()) >= self.config.bip324_required_checks
        )

    @staticmethod
    def _check_notes(checks: dict[str, bool]) -> list[str]:
        return [
            f"{name}={'yes' if passed else 'no'}"
            for name, passed in checks.items()
        ]

    def _bip324_initial_flight_in_range(self, size: int) -> bool:
        return (
            self.config.bip324_ellswift_bytes
            <= size
            <= self.config.bip324_ellswift_bytes + self.config.bip324_max_garbage_bytes
        )

    def _estimated_handshake_garbage(self, initial_flight_size: int) -> int | None:
        if not self._bip324_initial_flight_in_range(initial_flight_size):
            return None
        return initial_flight_size - self.config.bip324_ellswift_bytes

    def _block_threshold(self, flow: Flow) -> int:
        if self.config.block_arrival_min_bytes is not None:
            return max(1, self.config.block_arrival_min_bytes)
        total = sum(packet.effective_transport_payload_len for packet in flow.payload_packets())
        if total > 2_000_000:
            return 80_000
        if total > 100_000:
            return 20_000
        return 1500

    def _compact_block_threshold(self) -> int | None:
        if self.config.compact_block_min_bytes is None:
            return None
        return max(1, self.config.compact_block_min_bytes)

    def _large_transaction_threshold(self) -> int | None:
        if self.config.large_transaction_min_bytes is None:
            return None
        return max(1, self.config.large_transaction_min_bytes)

    def _peer_discovery_threshold(self) -> int | None:
        if self.config.peer_discovery_min_bytes is None:
            return None
        return max(1, self.config.peer_discovery_min_bytes)

    def _bucket_event(
        self,
        flow_id: str,
        timestamp: float,
        event_type: PassiveEventType,
        direction: Direction,
        observed_bytes: int,
        threshold: int | None,
    ) -> PassiveEvent:
        threshold = max(1, threshold or observed_bytes)
        details = {
            "threshold": threshold,
            "evidence": f"{event_type} threshold crossed in a passive time bucket",
            "limitations": "classified from encrypted-flow metadata only",
        }
        return PassiveEvent(
            dataset=self.config.dataset,
            flow_id=flow_id,
            timestamp=timestamp,
            event_type=event_type,
            signal_strength=min(1.0, observed_bytes / threshold),
            direction=direction,
            observed_bytes=observed_bytes,
            window_seconds=self.config.flow_window_seconds,
            details=details,
        )

    @staticmethod
    def _is_compact_block_candidate(
        observed_bytes: int,
        compact_threshold: int | None,
        large_tx_threshold: int | None,
    ) -> bool:
        if compact_threshold is None:
            return False
        large_tx_upper = compact_threshold * 3
        if large_tx_threshold is not None and large_tx_threshold > compact_threshold:
            large_tx_upper = large_tx_threshold - 1
        upper_bound = min(compact_threshold * 3, large_tx_upper)
        return compact_threshold <= observed_bytes <= upper_bound

    @staticmethod
    def _is_large_transaction_candidate(
        observed_bytes: int,
        large_tx_threshold: int | None,
        timestamp: float,
        flow_start: float,
    ) -> bool:
        if large_tx_threshold is None or timestamp - flow_start < 3.0:
            return False
        return large_tx_threshold <= observed_bytes <= max(large_tx_threshold * 3, large_tx_threshold + 1500)

    @staticmethod
    def _is_inv_candidate(observed_bytes: int, timestamp: float, flow_start: float) -> bool:
        if timestamp - flow_start < 1.0:
            return False
        return 20 <= observed_bytes <= 180

    @staticmethod
    def _estimated_inventory_items(observed_bytes: int) -> int:
        candidates = [
            (observed_bytes - overhead) // 36
            for overhead in (22, 24)
            if observed_bytes - overhead >= 36 and (observed_bytes - overhead) % 36 == 0
        ]
        if candidates:
            return min(candidates)
        return max(1, round(max(0, observed_bytes - 22) / 36))

    def _transaction_relay_exchange_events(
        self,
        flow_id: str,
        flow_start: float,
        buckets: dict[tuple[int, Direction], int],
        large_tx_threshold: int | None,
        timeline: list[PassiveTimelineBucket],
        segment_evidence: list[PassiveSegmentEvidence],
    ) -> list[PassiveEvent]:
        minimum_tx_bytes = max(200, round((large_tx_threshold or 400) * 0.60))
        small_upper = 260
        events: list[PassiveEvent] = []
        one_second = [row for row in timeline if row.scale_seconds == 1.0 and row.phase != "handshake"]
        quarter_second = [row for row in timeline if row.scale_seconds == 0.25 and row.phase != "handshake"]
        small_bursts = [
            row
            for row in quarter_second
            if 20 <= row.observed_bytes <= small_upper
        ]
        tx_bursts = [
            row
            for row in one_second
            if row.observed_bytes >= minimum_tx_bytes
        ]
        exact_inventory = [
            (
                row.timestamp,
                row.direction,
                row.tcp_payload_len,
                0.0,
                "paper_inv_or_getdata_size",
            )
            for row in segment_evidence
            if row.is_exact_size_evidence
            and "inv_or_getdata" in row.paper_size_candidates
            and row.phase != "handshake"
        ]
        fallback_inventory = [
            (
                row.first_packet_timestamp,
                row.direction,
                row.observed_bytes,
                row.scale_seconds,
                "small_burst_fallback",
            )
            for row in small_bursts
            if not any(
                exact[1] == row.direction
                and row.first_packet_timestamp <= exact[0] <= row.last_packet_timestamp
                for exact in exact_inventory
            )
        ]
        inventory_inputs = exact_inventory + fallback_inventory
        exact_tx = [
            (
                row.timestamp,
                row.direction,
                row.effective_payload_len,
                0.0,
                "tcp_segment_after_request",
            )
            for row in segment_evidence
            if row.retransmitted_bytes == 0
            and row.phase != "handshake"
            and row.effective_payload_len >= minimum_tx_bytes
            and "inv_or_getdata" not in row.paper_size_candidates
        ]
        fallback_tx = [
            (
                row.first_packet_timestamp,
                row.direction,
                row.observed_bytes,
                row.scale_seconds,
                "one_second_burst_fallback",
            )
            for row in tx_bursts
            if not any(
                exact[1] == row.direction
                and row.first_packet_timestamp <= exact[0] <= row.last_packet_timestamp
                for exact in exact_tx
            )
        ]
        tx_inputs = exact_tx + fallback_tx
        used_tx_buckets: set[tuple[float, Direction]] = set()
        for inv_timestamp, inv_direction, inv_bytes, inv_window, inv_source in inventory_inputs:
            request_direction = self._opposite_direction(inv_direction)
            request_candidates = [
                row
                for row in inventory_inputs
                if row[1] == request_direction
                and 0.0 <= row[0] - inv_timestamp <= 5.0
            ]
            if not request_candidates:
                continue
            request_timestamp, request_direction, request_bytes, request_window, request_source = min(
                request_candidates,
                key=lambda row: row[0] - inv_timestamp,
            )
            tx_candidates = [
                row
                for row in tx_inputs
                if row[1] == inv_direction
                and (row[0], row[1]) not in used_tx_buckets
                and 0.0 <= row[0] - request_timestamp <= self.TRANSACTION_SEQUENCE_WINDOW_SECONDS
            ]
            if not tx_candidates:
                continue
            tx_timestamp, tx_direction, tx_bytes, tx_window, tx_source = min(
                tx_candidates,
                key=lambda row: row[0] - request_timestamp,
            )
            used_tx_buckets.add((tx_timestamp, tx_direction))
            events.append(self._inventory_like_event(flow_id, inv_timestamp, inv_direction, inv_bytes))
            events.append(
                PassiveEvent(
                    dataset=self.config.dataset,
                    flow_id=flow_id,
                    timestamp=request_timestamp,
                    event_type=PassiveEventType.REQUEST_LIKE,
                    signal_strength=1.0,
                    direction=request_direction,
                    observed_bytes=request_bytes,
                    window_seconds=request_window,
                    details={
                        "threshold_min": 20,
                        "threshold_max": small_upper,
                        "evidence": "opposite-direction inventory-vector-sized segment shortly after announcement-like segment",
                        "size_evidence_source": request_source,
                        "limitations": "could be getdata-like, addr-like, or another encrypted small message",
                    },
                )
            )
            events.append(
                PassiveEvent(
                    dataset=self.config.dataset,
                    flow_id=flow_id,
                    timestamp=tx_timestamp,
                    event_type=PassiveEventType.TX_LIKE,
                    signal_strength=min(1.0, tx_bytes / max(minimum_tx_bytes, 1)),
                    direction=tx_direction,
                    observed_bytes=tx_bytes,
                    window_seconds=tx_window,
                    details={
                        "threshold": minimum_tx_bytes,
                        "size_evidence_source": tx_source,
                        "evidence": "medium/large burst after passive inventory/request-like exchange",
                        "limitations": "encrypted payload prevents exact tx message identification",
                    },
                )
            )
            events.append(
                PassiveEvent(
                    dataset=self.config.dataset,
                    flow_id=flow_id,
                    timestamp=tx_timestamp,
                    event_type=PassiveEventType.TRANSACTION_RELAY_EXCHANGE,
                    signal_strength=min(1.0, tx_bytes / max(minimum_tx_bytes, 1)),
                    direction=inv_direction,
                    observed_bytes=tx_bytes,
                    window_seconds=self.TRANSACTION_SEQUENCE_WINDOW_SECONDS,
                    details={
                        "estimated_tx_bytes": tx_bytes,
                        "inv_bytes": inv_bytes,
                        "getdata_bytes": request_bytes,
                        "inv_to_getdata_seconds": request_timestamp - inv_timestamp,
                        "getdata_to_tx_seconds": tx_timestamp - request_timestamp,
                        "threshold": minimum_tx_bytes,
                        "inventory_size_evidence_source": inv_source,
                        "request_size_evidence_source": request_source,
                        "tx_size_evidence_source": tx_source,
                        "evidence": "inventory-like burst, opposite request-like burst, then tx-like burst in one flow",
                        "limitations": "passive metadata sequence; exact INV/GETDATA/TX command names are validated only after detection",
                    },
                )
            )
        return events

    def _inventory_like_event(
        self,
        flow_id: str,
        timestamp: float,
        direction: Direction,
        observed_bytes: int,
    ) -> PassiveEvent:
        return PassiveEvent(
            dataset=self.config.dataset,
            flow_id=flow_id,
            timestamp=timestamp,
            event_type=PassiveEventType.INV_ANNOUNCEMENT,
            signal_strength=1.0,
            direction=direction,
            observed_bytes=observed_bytes,
            window_seconds=self.config.flow_window_seconds,
            details={
                "estimated_inventory_items": self._estimated_inventory_items(observed_bytes),
                "threshold_min": 20,
                "threshold_max": 180,
                "passive_family": str(PassiveEventType.INVENTORY_LIKE),
                "evidence": "small post-handshake encrypted burst with inventory-vector-sized byte count",
                "limitations": "high-confidence candidate, but encrypted payload prevents direct INV parsing",
            },
        )

    def _apply_temporal_context(
        self,
        events: list[PassiveEvent],
        observation_groups: dict[str, str],
    ) -> list[PassiveEvent]:
        wave_events = self._block_wave_events(events, observation_groups)
        contextualized: list[PassiveEvent] = []
        for event in events:
            if event.event_type in {PassiveEventType.BLOCK_ARRIVAL, PassiveEventType.COMPACT_BLOCK_ARRIVAL}:
                supporting_waves = [
                    wave
                    for wave in wave_events
                    if float(wave.details["first_event_timestamp"]) - 0.5
                    <= event.timestamp
                    <= float(wave.details["last_event_timestamp"]) + 1.5
                ]
                if not supporting_waves:
                    continue
                if event.event_type == PassiveEventType.BLOCK_ARRIVAL and not self._strong_block_burst(event):
                    continue
                supporting_wave = max(supporting_waves, key=lambda wave: wave.signal_strength)
                support_count = int(supporting_wave.details["supporting_flow_count"])
                details = dict(event.details)
                details["temporal_support_flow_count"] = support_count
                details["propagation_score"] = supporting_wave.signal_strength
                details["propagation_confidence"] = supporting_wave.confidence
                details["evidence"] = (
                    "large/compact-block-like burst inside a causally scored multi-flow propagation episode"
                )
                contextualized.append(event.model_copy(update={
                    "signal_strength": supporting_wave.signal_strength,
                    "confidence": supporting_wave.confidence,
                    "details": details,
                }))
                continue
            contextualized.append(event)
        return sorted(contextualized + wave_events, key=lambda event: (event.timestamp, str(event.event_type)))

    @staticmethod
    def _strong_block_burst(event: PassiveEvent) -> bool:
        threshold = int(event.details.get("threshold") or 0)
        return event.observed_bytes >= max(1500, threshold * 4)

    def _block_wave_events(
        self,
        events: list[PassiveEvent],
        observation_groups: dict[str, str],
    ) -> list[PassiveEvent]:
        candidates = [
            event
            for event in events
            if event.event_type in {PassiveEventType.BLOCK_ARRIVAL, PassiveEventType.COMPACT_BLOCK_ARRIVAL}
        ]
        precursor_types = {PassiveEventType.INV_ANNOUNCEMENT, PassiveEventType.REQUEST_LIKE}
        precursor_timestamps: dict[str, list[float]] = defaultdict(list)
        for candidate in events:
            if candidate.event_type in precursor_types:
                precursor_timestamps[candidate.flow_id].append(candidate.timestamp)
        waves: list[PassiveEvent] = []
        used: set[int] = set()
        ordered = sorted(enumerate(candidates), key=lambda item: item[1].timestamp)
        for position, (idx, event) in enumerate(ordered):
            if idx in used:
                continue
            cluster: list[tuple[int, PassiveEvent]] = []
            window_end = event.timestamp + self.BLOCK_WAVE_WINDOW_SECONDS
            for other_idx, other in ordered[position:]:
                if other.timestamp > window_end:
                    break
                if other_idx not in used:
                    cluster.append((other_idx, other))
            representatives: dict[str, tuple[int, PassiveEvent]] = {}
            for other_idx, candidate in cluster:
                group_id = observation_groups.get(candidate.flow_id, candidate.flow_id)
                previous = representatives.get(group_id)
                if previous is None or (candidate.timestamp, -candidate.observed_bytes) < (
                    previous[1].timestamp,
                    -previous[1].observed_bytes,
                ):
                    representatives[group_id] = (other_idx, candidate)
            if len(representatives) < 2:
                continue
            independent_events = [item for _, item in representatives.values()]
            causal_score, score_details = self._block_wave_score(
                independent_events,
                precursor_timestamps,
            )
            if causal_score < self.BLOCK_WAVE_MIN_SCORE:
                continue
            used.update(other_idx for other_idx, _ in cluster)
            flow_ids = {item.flow_id for _, item in cluster}
            representative = max(independent_events, key=lambda item: item.observed_bytes)
            first_ts = min(item.timestamp for item in independent_events)
            last_ts = max(item.timestamp for item in independent_events)
            confidence = self._confidence_label(causal_score)
            waves.append(
                PassiveEvent(
                    dataset=self.config.dataset,
                    flow_id=representative.flow_id,
                    timestamp=first_ts,
                    event_type=PassiveEventType.BLOCK_PROPAGATION_WAVE,
                    signal_strength=causal_score,
                    direction=Direction.BIDIRECTIONAL,
                    observed_bytes=sum(item.observed_bytes for item in independent_events),
                    window_seconds=max(0.1, last_ts - first_ts),
                    confidence=confidence,
                    details={
                        "supporting_flow_count": len(representatives),
                        "observed_flow_count": len(flow_ids),
                        "supporting_event_count": len(cluster),
                        "first_event_timestamp": first_ts,
                        "last_event_timestamp": last_ts,
                        "representative_flow_id": representative.flow_id,
                        "propagation_score": causal_score,
                        "propagation_confidence": confidence,
                        **score_details,
                        "evidence": "independent block-sized observations fit a passive causal-delay propagation model",
                        "mirrored_flow_deduplication": True,
                        "limitations": "probabilistic passive propagation signal; exact block command is validated only with logs",
                    },
                )
            )
        return waves

    def _block_wave_score(
        self,
        independent_events: list[PassiveEvent],
        precursor_timestamps: dict[str, list[float]],
    ) -> tuple[float, dict[str, object]]:
        ordered = sorted(independent_events, key=lambda item: item.timestamp)
        first_timestamp = ordered[0].timestamp
        delays = [max(0.0, item.timestamp - first_timestamp) for item in ordered]
        propagated_delays = delays[1:]
        timing_score = (
            sum(math.exp(-delay / self.BLOCK_PROPAGATION_DECAY_SECONDS) for delay in propagated_delays)
            / len(propagated_delays)
        )
        sizes = sorted(max(1, item.observed_bytes) for item in ordered)
        median_size = sizes[len(sizes) // 2]
        size_coherence_score = sum(
            min(size, median_size) / max(size, median_size)
            for size in sizes
        ) / len(sizes)
        precursor_count = sum(
            any(
                0.0 <= candidate.timestamp - precursor_timestamp <= 5.0
                for precursor_timestamp in precursor_timestamps.get(candidate.flow_id, [])
            )
            for candidate in ordered
        )
        precursor_score = precursor_count / len(ordered)
        support_score = min(1.0, (len(ordered) - 1) / 3)
        burst_score = sum(item.signal_strength for item in ordered) / len(ordered)
        score = min(1.0, (
            0.35 * timing_score
            + 0.25 * support_score
            + 0.20 * size_coherence_score
            + 0.15 * precursor_score
            + 0.05 * burst_score
        ))
        return score, {
            "causal_delays_seconds": [round(delay, 6) for delay in delays],
            "timing_likelihood_score": timing_score,
            "size_coherence_score": size_coherence_score,
            "precursor_support_score": precursor_score,
            "independent_support_score": support_score,
            "burst_strength_score": burst_score,
            "score_method": "passive_weighted_causal_delay_v1",
        }

    @staticmethod
    def _confidence_label(score: float) -> str:
        if score >= 0.82:
            return "high"
        if score >= 0.68:
            return "medium"
        return "low"

    @staticmethod
    def _opposite_direction(direction: Direction) -> Direction:
        return Direction.B_TO_A if direction == Direction.A_TO_B else Direction.A_TO_B

    def _is_peer_discovery_candidate(
        self,
        observed_bytes: int,
        peer_discovery_threshold: int | None,
        timestamp: float,
        flow_start: float,
    ) -> bool:
        if peer_discovery_threshold is None:
            return False
        elapsed = timestamp - flow_start
        lower_bound = max(20, peer_discovery_threshold)
        upper_bound = max(180, peer_discovery_threshold + 120)
        inside_time_window = elapsed >= 1.0
        if self.config.peer_discovery_max_elapsed_seconds is not None:
            inside_time_window = inside_time_window and elapsed <= self.config.peer_discovery_max_elapsed_seconds
        return inside_time_window and lower_bound <= observed_bytes <= upper_bound
