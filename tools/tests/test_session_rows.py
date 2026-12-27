"""The sessions of a growing rotation are read once, and are what reading all of them gives."""

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.desktop.investigation import session_rows, views
from tools.desktop.investigation.common import Problem

FILES = 24
GAP = 7


class SessionRows(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.addCleanup(session_rows._kept.clear)
        self.folder("a")

    def folder(self, name, mark=""):
        """Session 0 goes on through all files. Each file begins another for two files."""
        for n in range(1, FILES + 1):
            run = self.root / name / f"runs/{n}{mark}"
            run.mkdir(parents=True)
            rows = [self.row(k, n, mark) for k in (0, n, *([n - 1] if n > 1 else []))]
            (run / "sessions.ndjson").write_text("".join(json.dumps(r) + "\n" for r in rows))

    @staticmethod
    def row(k, n, mark=""):
        schema = "pcap-evidence.session-segment.v1"
        return dict(schema=schema, identity=f"s{k}", member=n, scope=dict(vlans=[1]), mark=mark)

    def data(self, count, name="a", mark="", **more):
        members = [dict(status="gap" if n == GAP else "committed") for n in range(1, count + 1)]
        return dict(
            directory=self.root / name,
            entry=dict(header_sha256="0" * 64),
            projection=dict(members=members),
            runs={str(n): f"runs/{n}{mark}" for n in range(1, count + 1)},
            dependencies={},
            **more,
        )

    def want(self, count, mark=""):
        found = {}
        for n in range(1, count + 1):
            if n != GAP:
                for k in (0, n, *([n - 1] if n > 1 else [])):
                    found[f"s{k}"] = self.row(k, n, mark)
        return found

    def reads(self, count, **more):
        with patch.object(views, "_read_rows", wraps=views._read_rows) as read:
            rows = session_rows.sessions(self.data(count, **more))
        # Their order is part of it, because views show them in it.
        self.assertEqual(list(rows.items()), list(self.want(count, more.get("mark", "")).items()))
        return [call.args[1] for call in read.call_args_list]

    def test_only_the_files_that_came_since_are_read(self):
        self.assertEqual(self.reads(5), [1, 2, 3, 4, 5])
        self.assertEqual(self.reads(5), [])
        self.assertEqual(self.reads(8), [6, 8])

    def test_a_version_some_files_back_is_there_too(self):
        self.reads(FILES)
        for count in (FILES - 1, FILES - session_rows._BACK, FILES):
            with self.subTest(count=count):
                self.assertEqual(self.reads(count), [])
        # One before that is read again, and the newest stays.
        self.assertEqual(len(self.reads(2)), 2)
        self.assertEqual(self.reads(FILES), [])

    def test_other_files_in_the_same_place_are_read(self):
        self.reads(3)
        self.folder("a", mark="b")
        self.assertEqual(self.reads(3, mark="b"), [1, 2, 3])
        self.assertEqual(self.reads(3), [1, 2, 3])

    def test_what_a_caller_does_with_the_rows_stays_with_it(self):
        rows = session_rows.sessions(self.data(3))
        rows.clear()
        self.assertEqual(self.reads(3), [])
        ports = dict(modbus=[1502])
        named = session_rows.sessions(self.data(3, ports=ports))
        self.assertEqual({tuple(row["ports"]["modbus"]) for row in named.values()}, {(1502,)})
        self.assertEqual(self.reads(3), [])

    def test_the_rows_before_count_too(self):
        with patch.object(session_rows, "_ROOM", len(self.want(FILES)) + 4):
            self.reads(FILES)
            (kept,) = session_rows._kept.values()
            before = [row for file in kept.replaced for row in file.values() if row]
            self.assertEqual(kept.size, len(kept.rows) + len(before))
            self.assertEqual((len(before), self.reads(FILES)), (4, []))
            self.assertEqual(self.reads(FILES - 2), [])
            self.assertEqual(len(self.reads(FILES - 3)), FILES - 4)

    def test_the_inputs_that_nobody_asked_for_longest_give_way(self):
        self.folder("b")
        with patch.object(session_rows, "_ROOM", 6 + 8 + 5 + 6):
            self.reads(5)
            self.reads(4, name="b")
            self.assertEqual((self.reads(5), self.reads(4, name="b")), ([], []))
            self.reads(5, name="b")
            self.assertEqual(self.reads(5, name="b"), [])
            self.assertEqual(self.reads(5), [1, 2, 3, 4, 5])

    def test_nothing_stays_of_what_could_not_be_read(self):
        self.reads(3)
        path = self.root / "a/runs/5/sessions.ndjson"
        raw = path.read_bytes()
        path.write_bytes(raw[:-5])
        with self.assertRaises(Problem):
            session_rows.sessions(self.data(5))
        path.write_bytes(raw)
        self.assertEqual(self.reads(5), [1, 2, 3, 4, 5])
        with patch.object(views, "MAX_ROWS", 6), self.assertRaises(Problem) as caught:
            session_rows.sessions(self.data(6))
        self.assertEqual(caught.exception.code, "view_limit")

    def test_one_session_is_found_in_the_last_file_that_names_it(self):
        data = self.data(FILES)
        for name, row in session_rows.sessions(data).items():
            self.assertEqual(session_rows.session(data, name), row)
        self.assertIsNone(session_rows.session(data, "none"))
        with patch.object(views, "_read_rows", wraps=views._read_rows) as read:
            session_rows.session(data, "s0")
        self.assertEqual([call.args[1] for call in read.call_args_list], [FILES])


if __name__ == "__main__":
    unittest.main()
