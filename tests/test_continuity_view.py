"""Synthetic local projection tests; no external client, data or IPC needed."""
import json
from pathlib import Path
import tempfile
import unittest

from integrations.continuity_view import NAME, ViewError, make_view, publish, read_view

BINDING = {"project_id": "p", "workspace_id": "w", "device_id": "d"}


def response():
    return {"ok": True, "result": {
        "config": dict(BINDING), "state_epoch": 7, "latest_seq": 9,
        "active_task": {"task_id": "synthetic"}, "task_selection": "unique",
        "unknown_operations": [{"operation_id": "unknown"}],
        "last_scan": {"complete": False}, "gap_since_complete": True,
        "files_has_more": True, "events_has_more": False}}


class ContinuityViewTests(unittest.TestCase):
    def test_roundtrip_preserves_unknown_and_partial(self):
        with tempfile.TemporaryDirectory() as d:
            view = make_view(response, BINDING, clock=lambda: 100)
            publish(d, view)
            saved = read_view(Path(d) / NAME, BINDING, clock=lambda: 101)
            self.assertEqual(saved, view)
            self.assertFalse(saved["execution_authority"])
            self.assertTrue(saved["recovery"]["gap_since_complete"])
            self.assertTrue(saved["recovery"]["files_has_more"])
            self.assertEqual(saved["recovery"]["unknown_operations"][0]["operation_id"], "unknown")

    def test_no_view_on_refusal_or_wrong_scope(self):
        for fetch in (lambda: {"ok": False}, lambda: {"ok": True, "result": {}},
                      lambda: {"ok": True, "result": {**response()["result"], "config": {"project_id": "other"}}}):
            with self.assertRaises(ViewError):
                make_view(fetch, BINDING, clock=lambda: 100)

    def test_stale_future_wrong_binding_and_authority_flag(self):
        with tempfile.TemporaryDirectory() as d:
            view = make_view(response, BINDING, clock=lambda: 100)
            publish(d, view)
            for now in (99, 116):
                with self.assertRaises(ViewError):
                    read_view(Path(d) / NAME, BINDING, clock=lambda: now)
            with self.assertRaises(ViewError):
                read_view(Path(d) / NAME, {**BINDING, "device_id": "wrong"}, clock=lambda: 101)
            publish(d, {**view, "execution_authority": True})
            with self.assertRaises(ViewError):
                read_view(Path(d) / NAME, BINDING, clock=lambda: 101)

    def test_symlink_read_denied_and_write_does_not_follow(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "target"
            target.write_text("unchanged")
            view_path = Path(d) / NAME
            view_path.symlink_to(target)
            with self.assertRaises(OSError):
                read_view(view_path, BINDING, clock=lambda: 101)
            publish(d, make_view(response, BINDING, clock=lambda: 100))
            self.assertEqual(target.read_text(), "unchanged")
            self.assertFalse(view_path.is_symlink())

    def test_slow_fetch_not_fresh(self):
        ticks = iter((100, 116))
        with self.assertRaises(ViewError):
            make_view(response, BINDING, clock=lambda: next(ticks))
