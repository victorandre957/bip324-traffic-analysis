import gzip
import ipaddress
import struct
from pathlib import Path
from typing import Iterator

from .models import PacketRecord, TransportProtocol


DLT_EN10MB = 1
DLT_LINUX_SLL = 113
DLT_LINUX_SLL2 = 276

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
PCAPNG_SECTION_HEADER = b"\x0a\x0d\x0d\x0a"
PCAPNG_BYTE_ORDER_LITTLE = b"\x4d\x3c\x2b\x1a"
PCAPNG_BYTE_ORDER_BIG = b"\x1a\x2b\x3c\x4d"
PCAPNG_INTERFACE_DESCRIPTION = 0x00000001
PCAPNG_ENHANCED_PACKET = 0x00000006
PCAPNG_IF_TSRESOL = 9


class PcapFormatError(ValueError):
    pass


class PcapFileReader:
    def __init__(self, path: str | Path, ignore_truncated_tail: bool = True) -> None:
        self.path = Path(path)
        self.ignore_truncated_tail = ignore_truncated_tail

    def packets(self) -> Iterator[PacketRecord]:
        with self._open_binary() as file_obj:
            magic = file_obj.read(4)
            if magic == PCAPNG_SECTION_HEADER:
                yield from self._pcapng_packets(file_obj)
                return

            rest = file_obj.read(20)
            header = magic + rest
            if len(header) != 24:
                raise PcapFormatError(f"{self.path} is too small to be a pcap")

            endian, ts_scale = self._parse_magic(header[:4])
            magic, version_major, version_minor, _tz, _sigfigs, _snaplen, link_type = struct.unpack(
                f"{endian}IHHIIII", header
            )
            if version_major != 2 or version_minor != 4:
                raise PcapFormatError(f"unsupported pcap version {version_major}.{version_minor}")

            packet_index = 0
            while True:
                packet_header = file_obj.read(16)
                if not packet_header:
                    break
                if len(packet_header) != 16:
                    if self.ignore_truncated_tail:
                        break
                    raise PcapFormatError(f"truncated packet header in {self.path}")

                ts_sec, ts_frac, captured_len, original_len = struct.unpack(f"{endian}IIII", packet_header)
                packet_data = file_obj.read(captured_len)
                if len(packet_data) != captured_len:
                    if self.ignore_truncated_tail:
                        break
                    raise PcapFormatError(f"truncated packet data in {self.path}")

                timestamp = ts_sec + (ts_frac / ts_scale)
                parsed = self._parse_packet(packet_index, timestamp, captured_len, original_len, link_type, packet_data)
                packet_index += 1
                if parsed is not None:
                    yield parsed

    def _open_binary(self):
        if self.path.suffix == ".gz":
            return gzip.open(self.path, "rb")
        return self.path.open("rb")

    def _pcapng_packets(self, file_obj) -> Iterator[PacketRecord]:
        raw = file_obj.read(8)
        if len(raw) != 8:
            raise PcapFormatError(f"{self.path} has a truncated pcapng section header")

        endian = self._pcapng_endian(raw[4:8])
        section_len = struct.unpack(f"{endian}I", raw[:4])[0]
        if section_len < 28:
            raise PcapFormatError(f"{self.path} has an invalid pcapng section length")
        file_obj.read(section_len - 12)

        link_types: dict[int, int] = {}
        timestamp_scales: dict[int, float] = {}
        packet_index = 0

        while True:
            header = file_obj.read(8)
            if not header:
                break
            if len(header) != 8:
                if self.ignore_truncated_tail:
                    break
                raise PcapFormatError(f"truncated pcapng block header in {self.path}")

            block_type, block_len = struct.unpack(f"{endian}II", header)
            if block_len < 12:
                raise PcapFormatError(f"invalid pcapng block length {block_len} in {self.path}")

            block_data = file_obj.read(block_len - 8)
            if len(block_data) != block_len - 8:
                if self.ignore_truncated_tail:
                    break
                raise PcapFormatError(f"truncated pcapng block data in {self.path}")

            body = block_data[:-4]
            if block_type == int.from_bytes(PCAPNG_SECTION_HEADER, byteorder="big"):
                if len(body) < 4:
                    raise PcapFormatError(f"truncated pcapng section header in {self.path}")
                endian = self._pcapng_endian(body[:4])
                link_types.clear()
                timestamp_scales.clear()
                continue

            if block_type == PCAPNG_INTERFACE_DESCRIPTION:
                interface_id = len(link_types)
                link_type, ts_scale = self._parse_pcapng_interface(body, endian)
                link_types[interface_id] = link_type
                timestamp_scales[interface_id] = ts_scale
                continue

            if block_type != PCAPNG_ENHANCED_PACKET or len(body) < 20:
                continue

            interface_id, ts_high, ts_low, captured_len, original_len = struct.unpack(f"{endian}IIIII", body[:20])
            link_type = link_types.get(interface_id)
            if link_type is None:
                continue

            packet_data = body[20:20 + captured_len]
            if len(packet_data) != captured_len:
                if self.ignore_truncated_tail:
                    break
                raise PcapFormatError(f"truncated pcapng packet data in {self.path}")

            timestamp_scale = timestamp_scales.get(interface_id, 1_000_000.0)
            timestamp = ((ts_high << 32) | ts_low) / timestamp_scale
            parsed = self._parse_packet(packet_index, timestamp, captured_len, original_len, link_type, packet_data)
            packet_index += 1
            if parsed is not None:
                yield parsed

    @staticmethod
    def _pcapng_endian(byte_order_magic: bytes) -> str:
        if byte_order_magic == PCAPNG_BYTE_ORDER_LITTLE:
            return "<"
        if byte_order_magic == PCAPNG_BYTE_ORDER_BIG:
            return ">"
        raise PcapFormatError(f"unsupported pcapng byte order magic {byte_order_magic.hex()}")

    @staticmethod
    def _parse_pcapng_interface(body: bytes, endian: str) -> tuple[int, float]:
        if len(body) < 8:
            raise PcapFormatError("truncated pcapng interface description")
        link_type, _reserved, _snaplen = struct.unpack(f"{endian}HHI", body[:8])
        timestamp_scale = 1_000_000.0
        for code, value in PcapFileReader._pcapng_options(body[8:], endian):
            if code == PCAPNG_IF_TSRESOL and value:
                resolution = value[0]
                if resolution & 0x80:
                    timestamp_scale = float(2 ** (resolution & 0x7F))
                else:
                    timestamp_scale = float(10 ** resolution)
        return link_type, timestamp_scale

    @staticmethod
    def _pcapng_options(data: bytes, endian: str) -> Iterator[tuple[int, bytes]]:
        offset = 0
        while offset + 4 <= len(data):
            code, length = struct.unpack(f"{endian}HH", data[offset:offset + 4])
            offset += 4
            if code == 0:
                break
            value = data[offset:offset + length]
            yield code, value
            offset += (length + 3) & ~3

    @staticmethod
    def _parse_magic(raw_magic: bytes) -> tuple[str, float]:
        if raw_magic == b"\xd4\xc3\xb2\xa1":
            return "<", 1_000_000.0
        if raw_magic == b"\xa1\xb2\xc3\xd4":
            return ">", 1_000_000.0
        if raw_magic == b"\x4d\x3c\xb2\xa1":
            return "<", 1_000_000_000.0
        if raw_magic == b"\xa1\xb2\x3c\x4d":
            return ">", 1_000_000_000.0
        raise PcapFormatError(f"unsupported pcap magic {raw_magic.hex()}")

    def _parse_packet(
        self,
        index: int,
        timestamp: float,
        captured_len: int,
        original_len: int,
        link_type: int,
        data: bytes,
    ) -> PacketRecord | None:
        ethertype, offset = self._link_payload(link_type, data)
        if ethertype == ETHERTYPE_IPV4:
            return self._parse_ipv4(index, timestamp, captured_len, original_len, link_type, data[offset:])
        if ethertype == ETHERTYPE_IPV6:
            return self._parse_ipv6(index, timestamp, captured_len, original_len, link_type, data[offset:])
        return None

    @staticmethod
    def _link_payload(link_type: int, data: bytes) -> tuple[int, int]:
        if link_type == DLT_EN10MB:
            if len(data) < 14:
                return 0, 0
            return struct.unpack("!H", data[12:14])[0], 14
        if link_type == DLT_LINUX_SLL:
            if len(data) < 16:
                return 0, 0
            return struct.unpack("!H", data[14:16])[0], 16
        if link_type == DLT_LINUX_SLL2:
            if len(data) < 20:
                return 0, 0
            return struct.unpack("!H", data[0:2])[0], 20
        return 0, 0

    @staticmethod
    def _parse_ipv4(
        index: int,
        timestamp: float,
        captured_len: int,
        original_len: int,
        link_type: int,
        data: bytes,
    ) -> PacketRecord | None:
        if len(data) < 20:
            return None
        version_ihl = data[0]
        version = version_ihl >> 4
        ihl = (version_ihl & 0x0F) * 4
        if version != 4 or ihl < 20 or len(data) < ihl:
            return None
        ip_total_len = struct.unpack("!H", data[2:4])[0]
        flags_fragment = struct.unpack("!H", data[6:8])[0]
        ip_flags = flags_fragment >> 13
        fragment_offset = flags_fragment & 0x1FFF
        ttl = data[8]
        protocol_num = data[9]
        src_ip = str(ipaddress.IPv4Address(data[12:16]))
        dst_ip = str(ipaddress.IPv4Address(data[16:20]))
        transport = data[ihl:]
        return PcapFileReader._parse_transport(
            index,
            timestamp,
            captured_len,
            original_len,
            link_type,
            TransportProtocol.TCP if protocol_num == 6 else TransportProtocol.UDP if protocol_num == 17 else None,
            src_ip,
            dst_ip,
            ip_total_len,
            ihl,
            4,
            ttl,
            ip_flags,
            bool(ip_flags & 0b010),
            bool(ip_flags & 0b001),
            fragment_offset,
            transport,
        )

    @staticmethod
    def _parse_ipv6(
        index: int,
        timestamp: float,
        captured_len: int,
        original_len: int,
        link_type: int,
        data: bytes,
    ) -> PacketRecord | None:
        if len(data) < 40 or data[0] >> 4 != 6:
            return None
        payload_len = struct.unpack("!H", data[4:6])[0]
        next_header = data[6]
        hop_limit = data[7]
        src_ip = str(ipaddress.IPv6Address(data[8:24]))
        dst_ip = str(ipaddress.IPv6Address(data[24:40]))
        transport = data[40:]
        return PcapFileReader._parse_transport(
            index,
            timestamp,
            captured_len,
            original_len,
            link_type,
            TransportProtocol.TCP if next_header == 6 else TransportProtocol.UDP if next_header == 17 else None,
            src_ip,
            dst_ip,
            payload_len + 40,
            40,
            6,
            hop_limit,
            None,
            None,
            None,
            None,
            transport,
        )

    @staticmethod
    def _parse_transport(
        index: int,
        timestamp: float,
        captured_len: int,
        original_len: int,
        link_type: int,
        protocol: TransportProtocol | None,
        src_ip: str,
        dst_ip: str,
        ip_total_len: int,
        ip_header_len: int,
        ip_version: int,
        ip_ttl: int | None,
        ip_flags: int | None,
        ip_dont_fragment: bool | None,
        ip_more_fragments: bool | None,
        ip_fragment_offset: int | None,
        transport: bytes,
    ) -> PacketRecord | None:
        tcp_window_size = None
        tcp_options: list[str] = []
        tcp_mss = None
        tcp_window_scale = None
        tcp_sack_permitted = None
        tcp_timestamp_present = None
        if protocol == TransportProtocol.TCP:
            if len(transport) < 20:
                return None
            src_port, dst_port = struct.unpack("!HH", transport[:4])
            sequence_number, ack_number = struct.unpack("!II", transport[4:12])
            data_offset = (transport[12] >> 4) * 4
            if data_offset < 20 or len(transport) < data_offset:
                return None
            flags = transport[13]
            tcp_window_size = struct.unpack("!H", transport[14:16])[0]
            tcp_options = PcapFileReader._parse_tcp_options(transport[20:data_offset])
            tcp_mss = PcapFileReader._tcp_option_value(tcp_options, "mss")
            tcp_window_scale = PcapFileReader._tcp_option_value(tcp_options, "ws")
            tcp_sack_permitted = "sackok" in tcp_options
            tcp_timestamp_present = "ts" in tcp_options
            payload_len = max(0, ip_total_len - ip_header_len - data_offset)
            prefix = transport[data_offset : data_offset + min(64, max(0, len(transport) - data_offset))]
        elif protocol == TransportProtocol.UDP:
            if len(transport) < 8:
                return None
            src_port, dst_port, udp_len = struct.unpack("!HHH", transport[:6])
            flags = 0
            sequence_number = None
            ack_number = None
            data_offset = 8
            payload_len = max(0, udp_len - 8)
            prefix = transport[8 : 8 + min(64, max(0, len(transport) - 8))]
        else:
            return None

        return PacketRecord(
            index=index,
            timestamp=timestamp,
            captured_len=captured_len,
            original_len=original_len,
            link_type=link_type,
            protocol=protocol,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            ip_total_len=ip_total_len,
            ip_version=ip_version,
            ip_ttl=ip_ttl,
            ip_flags=ip_flags,
            ip_dont_fragment=ip_dont_fragment,
            ip_more_fragments=ip_more_fragments,
            ip_fragment_offset=ip_fragment_offset,
            ipv6_hop_limit=ip_ttl if ip_version == 6 else None,
            transport_payload_len=payload_len,
            tcp_flags=flags,
            tcp_sequence_number=sequence_number,
            tcp_ack_number=ack_number,
            tcp_header_len=data_offset if protocol == TransportProtocol.TCP else None,
            tcp_window_size=tcp_window_size,
            tcp_options=tcp_options,
            tcp_mss=tcp_mss,
            tcp_window_scale=tcp_window_scale,
            tcp_sack_permitted=tcp_sack_permitted,
            tcp_timestamp_present=tcp_timestamp_present,
            captured_payload_prefix=prefix,
        )

    @staticmethod
    def _parse_tcp_options(data: bytes) -> list[str]:
        options: list[str] = []
        offset = 0
        while offset < len(data):
            kind = data[offset]
            if kind == 0:
                options.append("eol")
                break
            if kind == 1:
                options.append("nop")
                offset += 1
                continue
            if offset + 1 >= len(data):
                options.append(f"malformed:{kind}")
                break
            length = data[offset + 1]
            if length < 2 or offset + length > len(data):
                options.append(f"malformed:{kind}")
                break
            value = data[offset + 2 : offset + length]
            options.append(PcapFileReader._tcp_option_name(kind, value))
            offset += length
        return options

    @staticmethod
    def _tcp_option_name(kind: int, value: bytes) -> str:
        if kind == 2 and len(value) == 2:
            return f"mss:{struct.unpack('!H', value)[0]}"
        if kind == 3 and len(value) == 1:
            return f"ws:{value[0]}"
        if kind == 4 and not value:
            return "sackok"
        if kind == 5:
            return "sack"
        if kind == 8 and len(value) == 8:
            return "ts"
        return f"opt{kind}:{len(value)}"

    @staticmethod
    def _tcp_option_value(options: list[str], prefix: str) -> int | None:
        needle = f"{prefix}:"
        for option in options:
            if option.startswith(needle):
                try:
                    return int(option.removeprefix(needle))
                except ValueError:
                    return None
        return None
