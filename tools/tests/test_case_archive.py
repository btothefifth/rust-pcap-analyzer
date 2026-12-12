"""Case ZIP interoperability, refusal boundaries and create-only publication."""

import io
import os
import struct
import tempfile
import unittest
import warnings
import zipfile
from binascii import crc32
from pathlib import Path
from unittest.mock import patch

from tools.desktop.investigation import archive
from tools.desktop.investigation.common import Problem


def fixture(files, *, mode=0o100600, method=zipfile.ZIP_STORED):
    # Use an independent writer, including for names the case writer rejects.
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as z, warnings.catch_warnings():
        warnings.filterwarnings("ignore", "Duplicate name:", UserWarning)
        for name, data in files:
            member = zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0))
            member.create_system = 3
            member.external_attr = mode << 16
            z.writestr(member, data, compress_type=method)
    return stream.getvalue()


class CaseArchiveTests(unittest.TestCase):
    def refused(self, code, operation, *args):
        with self.assertRaises(Problem) as exc:
            operation(*args)
        self.assertEqual(exc.exception.code, code)
        self.assertEqual(exc.exception.artifact, "case_archive")

    def test_interoperable_sorted_fixed_metadata_and_round_trip(self):
        files = {"é/data.bin": b"PK\x05\x06", "a.json": b"{}", "other/empty": b""}
        raw = archive.encode(files)
        self.assertEqual(raw, fixture(sorted(files.items())))
        self.assertEqual(raw, archive.encode(dict(reversed(files.items()))))
        self.assertEqual(archive.decode(raw), files)
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            self.assertEqual(z.namelist(), sorted(files))
            self.assertEqual({name: z.read(name) for name in z.namelist()}, files)

    def test_paths_and_links_never_reach_the_filesystem(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "not-created"
            paths = [
                "../record",
                "sub/../record",
                "/record",
                str(target),
                "C:/record",
                "key:record",
                r"sub\record",
                "sub//record",
                "./record",
                "record/",
                "．．/record",
                "é" * (archive.MAX_NAME // 2 + 1),
            ]
            for name in paths:
                with self.subTest(name=name):
                    self.refused("archive_path", archive.decode, fixture([(name, b"data")]))
                    self.refused("archive_path", archive.encode, {name: b"data"})
            link = fixture([("a", os.fsencode(target))], mode=0o120777)
            self.refused("archive_symlink", archive.decode, link)
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_duplicate_names_including_compatibility_and_case_folding(self):
        for a, b in (("a", "a"), ("É", "E\u0301"), ("Straße", "STRASSE"), ("Ａ", "a")):
            with self.subTest(a=a, b=b):
                raw = fixture([(a, b"a"), (b, b"b")])
                self.refused("archive_duplicate", archive.decode, raw)
                if a != b:
                    self.refused("archive_duplicate", archive.encode, {a: b"a", b: b"b"})

    def test_stored_data_must_fill_its_slot_even_if_crc_of_prefix_matches(self):
        files = [("first", b"abcd"), ("second", b"efgh")]
        self.refused(
            "archive_compression", archive.decode, fixture(files, method=zipfile.ZIP_DEFLATED)
        )
        raw = bytearray(fixture(files))
        directory = raw.index(b"PK\x01\x02")
        for offset in (14, directory + 16):
            struct.pack_into("<III", raw, offset, crc32(b"abc"), 3, 3)
        self.refused("archive_size_mismatch", archive.decode, bytes(raw))

    def test_no_ambiguous_local_headers_or_uncovered_data(self):
        raw = fixture([("a", b"abcd")])
        self.refused("archive_crc", archive.decode, raw.replace(b"abcd", b"abce"))
        for changed in (
            raw[:30] + b"b" + raw[31:],  # local name disagrees with the directory
            raw[:6] + b"\x01" + raw[7:],  # encryption flag
            raw[:-1],
            raw + b"after",
            b"before" + raw,
            fixture([("z", b""), ("a", b"")]),
            fixture([("a", b"x")], mode=0o100777),
        ):
            with self.subTest(changed=changed[:32]):
                self.refused("archive_noncanonical", archive.decode, changed)

    def test_member_count_at_and_over_limit(self):
        files = {str(i): b"" for i in range(archive.MAX_MEMBERS)}
        self.assertEqual(archive.decode(archive.encode(files)), files)
        files["extra"] = b""
        self.refused("archive_member_count", archive.encode, files)
        self.refused("archive_member_count", archive.decode, fixture(sorted(files.items())))

    def test_byte_limits_include_exact_zip_overhead(self):
        # Scale down the byte caps while exercising real input and output bytes.
        at_limit = {"a": b"abcd", "b": b"efg"}
        raw = fixture(at_limit.items())
        with patch.multiple(archive, MAX_MEMBER=4, MAX_PACKAGE=len(raw)):
            self.assertEqual(archive.encode(at_limit), raw)
            self.assertEqual(archive.decode(raw), at_limit)
            for code, files in (
                ("archive_member_bytes", {"a": b"abcde"}),
                ("archive_package_bytes", {"a": b"abcd", "b": b"efgh"}),
            ):
                with self.subTest(code=code):
                    self.refused(code, archive.encode, files)
                    self.refused(code, archive.decode, fixture(files.items()))

    def test_failed_link_never_publishes_and_retry_cannot_overwrite(self):
        raw = archive.encode({"a": b"data"})
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "case.zip"
            with (
                patch.object(os, "link", side_effect=InterruptedError),
                self.assertRaises(InterruptedError),
            ):
                archive.publish(path, raw)
            self.assertEqual(list(path.parent.iterdir()), [])
            archive.publish(path, raw)
            other = archive.encode({"b": b"different"})
            self.refused("destination_exists", archive.publish, path, other)
            self.assertEqual(path.read_bytes(), raw)
            self.assertEqual(list(path.parent.iterdir()), [path])
