"""The shared fixture builder and the --check mode of every generator."""

import contextlib
import io
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import (
    build_hardening_corpus,
    history_fixtures,
    make_fixtures,
    make_semantic_fixtures,
    product_fixtures,
    research_cases,
)
from scripts import fixture_builder as build

A = bytes([192, 0, 2, 1])
B = bytes([192, 0, 2, 2])
GENERATORS = (
    make_fixtures,
    make_semantic_fixtures,
    product_fixtures,
    history_fixtures,
    research_cases,
    build_hardening_corpus,
)


def quiet(function, *arguments, **keywords):
    with contextlib.redirect_stdout(io.StringIO()) as output:
        status = function(*arguments, **keywords)
    return status, output.getvalue()


class Builders(unittest.TestCase):
    def test_internet_checksum_matches_the_rfc_1071_worked_example(self):
        self.assertEqual(build.internet_checksum(bytes.fromhex("0001f203f4f5f6f7")), 0x220D)
        self.assertEqual(build.internet_checksum(b"\x01"), 0xFEFF)

    def test_crc_check_values(self):
        self.assertEqual(build.dnp3_crc(b"123456789"), 0xEA82)
        self.assertEqual(build.crc(b"123456789", 16, 0x1021, 0xFFFF, False, 0), 0x29B1)

    def test_headers_carry_checksums_that_verify(self):
        for payload in (b"", b"x", b"evidence"):
            segment = build.tcp(payload, A, B, 40000, 502, 1000, 0, 0x18, window=4096)
            pseudo = build.pseudo_header(A, B, build.PROTOCOL_TCP, len(segment))
            self.assertEqual(build.internet_checksum(pseudo + segment), 0)
            datagram = build.udp(payload, A, B, 12000, 12001)
            pseudo = build.pseudo_header(A, B, build.PROTOCOL_UDP, len(datagram))
            self.assertEqual(build.internet_checksum(pseudo + datagram), 0)
            packet = build.ipv4(segment, build.PROTOCOL_TCP, A, B, fragment=0x4000)
            self.assertEqual(build.internet_checksum(packet[:20]), 0)
            self.assertEqual(struct.unpack("!H", packet[2:4])[0], len(packet))

    def test_pcap_records_follow_the_clock(self):
        raw = build.pcap([b"ab", b"cde"], lambda index: (7, index * 10), endian=">", nanos=True)
        self.assertEqual(struct.unpack(">IHHiIII", raw[:24]), (0xA1B23C4D, 2, 4, 0, 0, 65535, 1))
        self.assertEqual(struct.unpack(">IIII", raw[24:40]), (7, 0, 2, 2))
        self.assertEqual(raw[40:42], b"ab")
        self.assertEqual(struct.unpack(">IIII", raw[42:58]), (7, 10, 3, 3))
        self.assertEqual(raw[58:], b"cde")

    def test_pcapng_blocks_are_padded_and_carry_both_lengths(self):
        block = build.pcapng_block(6, b"abcde")
        self.assertEqual(len(block), 20)
        self.assertEqual(struct.unpack("<II", block[:8]), (6, 20))
        self.assertEqual(block[8:16], b"abcde\0\0\0")
        self.assertEqual(struct.unpack("<I", block[16:])[0], 20)

    def test_dnp3_frame_splits_user_data_into_checked_blocks(self):
        frame = build.dnp3_frame(bytes(range(20)), source=1, destination=2, control=0xC4)
        self.assertEqual(frame[:8], bytes([5, 0x64, 25, 0xC4, 2, 0, 1, 0]))
        self.assertEqual(len(frame), 10 + 16 + 2 + 4 + 2)
        self.assertEqual(struct.unpack("<H", frame[26:28])[0], build.dnp3_crc(bytes(range(16))))
        with self.assertRaises(ValueError):
            build.dnp3_frame(bytes(251), 1, 2, 0xC4)


class Store(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="pcap-fixture-builder-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.files = {"a.bin": b"alpha", "nested/b.bin": b"beta"}

    def listing(self):
        return sorted(
            (path.relative_to(self.root).as_posix(), path.read_bytes())
            for path in self.root.rglob("*")
            if path.is_file()
        )

    def test_write_then_check_is_clean(self):
        self.assertEqual(quiet(build.store, self.root, self.files, build.Mode.WRITE)[0], 0)
        self.assertEqual(quiet(build.store, self.root, self.files, build.Mode.CHECK)[0], 0)

    def test_check_reports_each_kind_of_drift_and_writes_nothing(self):
        quiet(build.store, self.root, self.files, build.Mode.WRITE)
        (self.root / "a.bin").write_bytes(b"alphA")
        (self.root / "nested/b.bin").unlink()
        (self.root / "nested/stray.bin").write_bytes(b"left behind")
        before = self.listing()
        status, output = quiet(
            build.store, self.root, self.files, build.Mode.CHECK, owned=("nested",)
        )
        self.assertEqual(status, 1)
        self.assertIn("differs: a.bin", output)
        self.assertIn("missing: nested/b.bin", output)
        self.assertIn("not generated: nested/stray.bin", output)
        self.assertEqual(self.listing(), before)

    def test_unowned_directories_may_hold_other_files(self):
        quiet(build.store, self.root, self.files, build.Mode.WRITE)
        (self.root / "hand-authored.json").write_bytes(b"{}")
        self.assertEqual(build.differences(self.root, self.files), [])
        self.assertEqual(
            build.differences(self.root, self.files, owned=(".",)),
            ["not generated: hand-authored.json"],
        )

    def test_create_refuses_to_replace_different_bytes(self):
        self.assertEqual(quiet(build.store, self.root, self.files, build.Mode.CREATE)[0], 0)
        self.assertEqual(quiet(build.store, self.root, self.files, build.Mode.CREATE)[0], 0)
        (self.root / "a.bin").write_bytes(b"other")
        with self.assertRaises(build.FixtureDrift):
            quiet(build.store, self.root, self.files, build.Mode.CREATE)
        self.assertEqual((self.root / "a.bin").read_bytes(), b"other")

    def test_create_refuses_a_symlinked_destination(self):
        target = self.root / "real"
        target.mkdir()
        (self.root / "link").symlink_to(target)
        with self.assertRaises(build.FixtureDrift):
            build.write_new_or_same(self.root / "link" / "a.bin", b"alpha")
        self.assertEqual(list(target.iterdir()), [])


class GeneratorChecks(unittest.TestCase):
    def test_every_generator_matches_the_checked_in_bytes(self):
        for generator in GENERATORS:
            with self.subTest(generator=generator.__name__):
                status, output = quiet(generator.main, ["--check"])
                self.assertEqual(status, 0, output)
                self.assertIn("verified", output)

    def test_check_fails_on_a_single_changed_byte(self):
        with tempfile.TemporaryDirectory(prefix="pcap-fixture-check-") as temporary:
            root = Path(temporary)
            make_semantic_fixtures.write(root)
            arguments = ["--check", "--output", str(root)]
            self.assertEqual(quiet(make_semantic_fixtures.main, arguments)[0], 0)
            capture = root / "modbus_bits_valid.pcap"
            raw = bytearray(capture.read_bytes())
            raw[-1] ^= 1
            capture.write_bytes(raw)
            status, output = quiet(make_semantic_fixtures.main, arguments)
            self.assertEqual(status, 1)
            self.assertIn("differs: modbus_bits_valid.pcap", output)
            self.assertEqual(capture.read_bytes(), bytes(raw))

    def test_directory_generators_report_drift_from_their_own_output(self):
        for generator in (make_fixtures, product_fixtures, history_fixtures):
            with self.subTest(generator=generator.__name__):
                files = generator.generated()
                files = dict(files[0] if isinstance(files, tuple) else files)
                name = sorted(files)[0]
                files[name] += b"\0"
                directory = getattr(generator, "DIRECTORY", None) or generator.FIX
                self.assertEqual(build.differences(directory, files), [f"differs: {name}"])

    def test_hardening_corpus_check_fails_when_the_pinned_digest_differs(self):
        with mock.patch.object(build_hardening_corpus, "MANIFEST_SHA256", "0" * 64):
            status, output = quiet(build_hardening_corpus.check)
        self.assertEqual(status, 1)
        self.assertIn("pinned", output)

    def test_hardening_corpus_writes_what_it_pins(self):
        with tempfile.TemporaryDirectory(prefix="pcap-hardening-corpus-") as temporary:
            manifest = build_hardening_corpus.generate(Path(temporary) / "corpus")
            written = sorted(p for p in (Path(temporary) / "corpus").rglob("*.bin"))
            self.assertEqual(len(written), manifest["target_copies"])
            self.assertEqual(manifest["seed_count"], len(build_hardening_corpus.seeds()))


if __name__ == "__main__":
    unittest.main()
