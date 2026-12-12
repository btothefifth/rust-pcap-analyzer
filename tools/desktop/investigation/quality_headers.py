"""A forward pass over fixed capture headers in the order sealed in range-index.v1."""

import hashlib
import os
import struct
from fractions import Fraction

from tools.evidence.containers import MAGICS

from .common import Problem

# See crates/index/src/range.rs. Metadata supplies the interface clock and snaplen.
_PACKET = struct.Struct("<QQIIII32s")
_META = struct.Struct("<BQI32sIIIIBBq")


def require(ok):
    if not ok:
        raise Problem("quality_reconciliation", "member", "restore_dependency")


def limit(field, maximum):
    raise Problem("quality_limit", field, "reduce_input", field=field, limit=maximum)


class Pass:
    def __init__(self, maximum):
        self.maximum = maximum
        self.records = self.bytes = 0

    def cost(self):
        return dict(records_visited=self.records, bytes_read=self.bytes)

    def _read(self, stream, offset, length):
        if self.bytes + length > self.maximum:
            limit("source_bytes", self.maximum)
        stream.seek(offset)
        data = stream.read(length)
        self.bytes += len(data)
        require(len(data) == length)
        return data

    def frames(self, path, index, source, obj):
        """Yield local frame, record length, time, cut and TCP witness."""
        require(index.startswith(b"PCRIX001\x01\x00"))
        seal = hashlib.sha256(b"pcap-evidence.range-index.v1\0")
        seal.update(memoryview(index)[:-32])
        require(seal.digest() == index[-32:])
        end = len(index) - 48
        trailer, count = struct.unpack_from("<QQ", index, end)
        require(trailer == 10 + count * _PACKET.size and count == source["packets"])
        container, blocks = struct.unpack_from("<BI", index, trailer)
        require(container in (1, 2) or (container == 0 and source["records"] == 0))
        meta = trailer + 5
        cursor = meta + blocks * _META.size
        require(cursor <= end and count + blocks == source["records"])
        for name in ("store", "key", "version"):
            (length,) = struct.unpack_from("<I", index, cursor)
            cursor += 4
            require(
                cursor + length <= end and index[cursor : cursor + length] == obj[name].encode()
            )
            cursor += length
        require(cursor + 48 == end)
        size, sha, records = struct.unpack_from("<Q32sQ", index, cursor)
        require(
            size == source["bytes"]
            and sha.hex() == source["sha256"]
            and records == source["records"]
        )
        require(path.is_file() and not path.is_symlink())
        # Unbuffered so the reported read cost never hides payload prefetch.
        with path.open("rb", buffering=0) as stream:
            require(os.fstat(stream.fileno()).st_size == size)
            offset = block = packet = section_start = 0
            order = None
            section = None
            while offset < size:
                self.records += 1
                if block < blocks:
                    tag, start, length, _, sid, *_ = _META.unpack_from(
                        index, meta + block * _META.size
                    )
                    require(offset <= start and length > 0 and start + length <= size)
                    if start == offset:
                        if tag == 1:
                            require(container == 1 and offset == 0 and length == 24)
                            order, _ = MAGICS[self._read(stream, offset, 4)]
                        elif tag == 2:
                            require(container == 2 and length >= 28)
                            bom = self._read(stream, offset + 8, 4)
                            order = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}[bom]
                            section_start, section = block, sid
                        elif tag == 3:
                            require(container == 2 and sid == section and length >= 20)
                        else:
                            require(tag == 4)
                        offset += length
                        block += 1
                        continue
                require(order and packet < count)
                frame, start, length, data, interface, flag, _ = _PACKET.unpack_from(
                    index, 10 + packet * _PACKET.size
                )
                packet += 1
                require(frame == packet and start == offset and 0 < data <= length <= size - offset)
                require(section_start <= interface < block)
                info = _META.unpack_from(index, meta + interface * _META.size)
                require(info[0] == (1 if container == 1 else 3))
                require(container == 1 or info[4] == section)
                require(data == 16 if container == 1 else data in (12, 28))
                raw = self._read(stream, start, data)
                time, cap, cut = _decode(order, raw, length, info)
                require(flag == int(time is not None))
                payload_cut = cut > 0 and self._tcp_cut(
                    stream, start + data, info[6], cap, cap + cut
                )
                yield frame, length, time, cut, payload_cut
                offset += length
            require(block == blocks and packet == count)

    def _tcp_cut(self, stream, start, link, cap, original):
        """Recognize only a complete TCP header followed by a cut inside its IP extent.

        Read fixed headers in order. Ignore fragments, tunnels and extension
        chains rather than guessing a transport or assigning a session.
        """

        def read(offset, size):
            require(offset + size <= cap)
            return self._read(stream, start + offset, size)

        if cap < 40:
            return False
        if link in (1, 113, 276):
            offset = {1: 14, 113: 16, 276: 20}[link]
            header = read(0, offset)
            ethertype = int.from_bytes(header[:2] if link == 276 else header[-2:], "big")
            for _ in range(8):
                if ethertype not in (0x8100, 0x88A8, 0x9100) or offset + 4 > cap:
                    break
                ethertype = int.from_bytes(read(offset, 4)[2:], "big")
                offset += 4
            version = {0x0800: 4, 0x86DD: 6}.get(ethertype)
        elif link in (0, 108):
            offset = 4
            family = read(0, offset)
            groups = {2: 4, 10: 6, 24: 6, 28: 6, 30: 6}
            version = groups.get(int.from_bytes(family, "big"))
            if link == 0 and version is None:
                version = groups.get(int.from_bytes(family, "little"))
        elif link in (101, 228, 229):
            offset = 0
            version = {101: 0, 228: 4, 229: 6}[link]
        else:
            return False
        if version is None or offset + 40 > cap:
            return False
        ip = read(offset, 20)
        if version and version != ip[0] >> 4:
            return False
        if ip[0] >> 4 == 4:
            size = (ip[0] & 15) * 4
            if size < 20 or ip[9] != 6 or int.from_bytes(ip[6:8], "big") & 0xBFFF:
                return False
            end = offset + int.from_bytes(ip[2:4], "big")
        elif ip[0] >> 4 == 6 and ip[6] == 6:
            size = 40
            end = offset + size + int.from_bytes(ip[4:6], "big")
        else:
            return False
        tcp = offset + size
        if not cap < end <= original or tcp + 20 > cap:
            return False
        header = read(tcp, 20)
        tcp_size = (header[12] >> 4) * 4
        return 20 <= tcp_size <= cap - tcp


def _decode(order, raw, length, info):
    _, _, _, _, _, interface, _, snaplen, kind, exp, base = info
    require(kind in (1, 2) and exp <= 127)
    scale = (10 if kind == 1 else 2) ** exp
    if len(raw) == 16:
        seconds, fraction, cap, original = struct.unpack(order + "IIII", raw)
        require(length == 16 + cap and fraction < scale)
        ticks = seconds * scale + fraction
    else:
        block, size = struct.unpack_from(order + "II", raw)
        require(size == length and size % 4 == 0)
        if block == 3:
            require(len(raw) == 12 and interface == 0)
            (original,) = struct.unpack_from(order + "I", raw, 8)
            cap = min(snaplen or original, original)
            require(length == 16 + ((cap + 3) & ~3))
            return None, cap, original - cap
        require(block in (2, 6) and len(raw) == 28)
        iface, high, low, cap, original = struct.unpack_from(
            order + ("H2xIIII" if block == 2 else "IIIII"), raw, 8
        )
        require(iface == interface and length >= 32 + ((cap + 3) & ~3))
        ticks = (high << 32) + low
    require(cap <= original and (not snaplen or cap <= snaplen))
    return Fraction(ticks * 1_000_000_000, scale) + base * 1_000_000_000, cap, original - cap
