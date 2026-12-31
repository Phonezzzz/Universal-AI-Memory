import json
import tempfile
import unittest
from pathlib import Path

from integrations.codex_archive import connect, scan, search


def line(kind, **payload):
    return json.dumps(dict(timestamp="2026-01-03T01:02:03Z", type=kind, payload=payload)).encode() + b"\n"


def msg(text, role="user", **extra):
    return line("response_item", type="message", role=role,
                content=[dict(type="text", text=text)], **extra)


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name)
        self.root = home / "sessions"
        folder = self.root / "2026"
        folder.mkdir(parents=True)
        self.path = folder / "rollout-a.jsonl"
        self.header = line("session_meta", id="a")
        self.path.write_bytes(self.header)
        self.state = home / "private"
        self.db = connect(self.state)
        self.addCleanup(self.db.close)

    def sync(self):
        return scan(self.db, self.root)

    def append(self, data):
        with self.path.open("ab") as f:
            f.write(data)

    def test_exact_repeat_partial_restart_and_search(self):
        self.append(msg(" да ", id="original") + msg(" да ") + msg("ответ", "assistant")[:-1])
        self.assertEqual(self.sync()["added"], 2)
        with connect(self.state) as other:
            self.assertEqual(scan(other, self.root)["added"], 0)
        self.append(b"\n")
        self.assertEqual(self.sync()["added"], 1)
        self.assertEqual(self.sync()["added"], 0)
        rows = search(self.db, "да")
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["text"], " да ")
        self.assertEqual(rows[0]["source_id"], "original")
        self.assertEqual(rows[0]["timestamp"], "2026-01-03T01:02:03Z")
        self.assertEqual(search(self.db, "ответ")[0]["role"], "assistant")

    def test_filters_and_duplicates(self):
        self.append(msg("<environment_context>omit") + msg("omit", "developer")
                    + line("response_item", type="reasoning", text="omit")
                    + line("event_msg", type="user_message", message="omit")
                    + line("response_item", type="function_call_output", output="omit")
                    + msg("keep", "assistant"))
        (self.root / "rollout-copy.jsonl").write_bytes(self.path.read_bytes())
        self.assertEqual(self.sync()["added"], 1)
        self.assertFalse(search(self.db, "omit"))
        self.assertEqual(search(self.db, "keep")[0]["role"], "assistant")

    def test_corruption_and_rewrite(self):
        self.append(msg("first"))
        self.sync()
        self.append(msg("second") + b"broken\n")
        self.assertEqual(self.sync()["errors"], 1)
        self.assertFalse(search(self.db, "second"))
        self.path.write_bytes(self.header + msg("other"))
        self.assertEqual(self.sync()["errors"], 1)
        self.assertTrue(search(self.db, "first"))
        self.assertFalse(search(self.db, "other"))

    def test_no_follow(self):
        (self.root / "rollout-link.jsonl").symlink_to(self.path)
        self.assertEqual(self.sync()["errors"], 1)

    def test_unknown_format(self):
        self.path.write_bytes(msg("first"))
        self.assertEqual(self.sync()["errors"], 1)
        self.assertFalse(search(self.db, "first"))

    def test_isolated_failures_and_same_size_edit(self):
        self.append(msg("one"))
        self.sync()
        self.path.write_bytes(self.header + msg("two"))
        (self.root / "rollout-b.jsonl").write_bytes(line("session_meta", id="b") + msg("one"))
        stats = self.sync()
        self.assertEqual((stats["errors"], stats["added"]), (1, 1))
        self.assertEqual([r["session"] for r in search(self.db, "one")], ["a", "b"])
        self.assertFalse(search(self.db, "two"))

    def test_no_shared_state(self):
        self.state.chmod(0o755)
        with self.assertRaises(PermissionError):
            connect(self.state)
