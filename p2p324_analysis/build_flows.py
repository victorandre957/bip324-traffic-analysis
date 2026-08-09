import hashlib
from collections import OrderedDict, defaultdict
from collections.abc import Iterable

from .models import Endpoint, Flow, FlowKey, PacketRecord, TransportProtocol


class BidirectionalFlowBuilder:
    def build(self, packets: Iterable[PacketRecord]) -> list[Flow]:
        flows: list[Flow] = []
        current: OrderedDict[FlowKey, Flow] = OrderedDict()
        session_counts: dict[FlowKey, int] = defaultdict(int)
        highest_payload_end: dict[tuple[int, Endpoint], int] = {}
        for packet in packets:
            key = self._flow_key(packet.protocol, packet.src, packet.dst)
            flow = current.get(key)
            if flow is None or self._starts_new_tcp_session(packet, flow):
                flow = Flow(key=key, session_index=session_counts[key])
                session_counts[key] += 1
                current[key] = flow
                flows.append(flow)

            packet = self._with_tcp_delivery_metadata(packet, flow, highest_payload_end)
            flow.packets.append(packet)
        return flows

    @staticmethod
    def flow_id(key: FlowKey, session_index: int = 0) -> str:
        raw = (
            f"{key[0]}|{key[1][0]}:{key[1][1]}|{key[2][0]}:{key[2][1]}"
            f"|session={session_index}"
        )
        return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]

    @staticmethod
    def id_for_flow(flow: Flow) -> str:
        return BidirectionalFlowBuilder.flow_id(flow.key, flow.session_index)

    @staticmethod
    def _starts_new_tcp_session(packet: PacketRecord, flow: Flow) -> bool:
        if packet.protocol != TransportProtocol.TCP or not (packet.tcp_flags & 0x02):
            return False
        prior_syns = [item for item in flow.packets if item.tcp_flags & 0x02 and item.src == packet.src]
        if not prior_syns:
            return False
        return all(item.tcp_sequence_number != packet.tcp_sequence_number for item in prior_syns)

    @staticmethod
    def _with_tcp_delivery_metadata(
        packet: PacketRecord,
        flow: Flow,
        highest_payload_end: dict[tuple[int, Endpoint], int],
    ) -> PacketRecord:
        if (
            packet.protocol != TransportProtocol.TCP
            or packet.transport_payload_len <= 0
            or packet.tcp_sequence_number is None
        ):
            return packet

        state_key = (id(flow), packet.src)
        sequence = packet.tcp_sequence_number
        payload_end = sequence + packet.transport_payload_len
        highest = highest_payload_end.get(state_key)
        retransmitted = 0 if highest is None else max(0, min(payload_end, highest) - sequence)
        out_of_order = highest is not None and sequence < highest and payload_end > highest
        highest_payload_end[state_key] = max(highest or payload_end, payload_end)
        return packet.model_copy(
            update={
                "tcp_retransmitted_bytes": retransmitted,
                "tcp_out_of_order": out_of_order,
            }
        )

    @staticmethod
    def _flow_key(protocol: TransportProtocol, src: Endpoint, dst: Endpoint) -> FlowKey:
        return (protocol, src, dst) if src <= dst else (protocol, dst, src)
