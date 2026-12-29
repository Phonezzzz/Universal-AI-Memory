"""Independent transport tests; real socket test skipped only on observed OS denial."""
from __future__ import annotations

import errno
from io import BytesIO
import json
import os
from pathlib import Path
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest

from uam.server import (
    MAX_REQUEST, Registry, TransportError, _Handler, _handle_request,
    _socket_path, initialize, json_decode, json_encode, read_token, request,
)


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="uam-transport-")
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)
        self.root = self.dir / "state"
        self.ownerfile = self.dir / "owner.credential"
        self.assertTrue(initialize(self.root, self.ownerfile)["initialized"])
        self.owner = read_token(self.ownerfile)
        self.registry = Registry(self.root)

    def cli(self, *args, data=None):
        p = subprocess.run([sys.executable, "-m", "uam", *map(str, args)],
                           cwd=Path(__file__).resolve().parents[1],
                           input=data, capture_output=True, timeout=30)
        self.assertEqual(p.stderr, b"")
        return p.returncode, json.loads(p.stdout)

    def rpc(self, p, token, method, args=None):
        return _handle_request({"principal": p, "token": token,
                                "method": method, "args": args or {}},
                               self.root, self.registry)

    def owner_rpc(self, method, args=None):
        response = self.rpc("owner", self.owner, method, args)
        self.assertTrue(response["ok"], response)
        return response["result"]

    def issue(self, principal):
        path = self.dir / (principal + ".credential")
        self.registry.issue(principal, path)
        return read_token(path), path

    def assertCode(self, code, fn, *args, **kwargs):
        with self.assertRaises(TransportError) as raised:
            fn(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)

    def test_cli_init_secure_and_non_overwrite(self):
        state = self.dir / "cli-state"
        cred = self.dir / "cli-owner"
        rc, obj = self.cli("init", "--root", state, "--owner-token-file", cred)
        self.assertEqual(rc, 0)
        self.assertTrue(obj["ok"])
        token = read_token(cred)
        self.assertTrue(token.startswith("uam1_"))
        self.assertNotIn(token, json.dumps(obj))
        self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o700)
        for f in (cred, state / "state.sqlite3", state / "auth.json", state / "auth.lock"):
            self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)
        self.assertNotIn(token.encode(), (state / "auth.json").read_bytes())
        rc, obj = self.cli("init", "--root", state, "--owner-token-file", cred)
        self.assertEqual(rc, 1)
        self.assertEqual(obj["error"]["code"], "ROOT_NOT_EMPTY")
        self.assertEqual(read_token(cred), token)

    def test_authentication_scope_and_revoke(self):
        first, _ = self.issue("agent-a")
        second, _ = self.issue("agent-b")
        self.owner_rpc("project/create", {"id": "alpha", "title": "Alpha", "description": "Synthetic scope"})
        self.owner_rpc("access/grant", {"principal": "agent-a", "scope": "alpha", "permission": "read"})
        self.assertTrue(self.rpc("agent-a", first, "project/get", {"id": "alpha"})["ok"])
        self.assertFalse(self.rpc("agent-b", second, "project/get", {"id": "alpha"})["ok"])
        self.assertFalse(self.rpc("agent-a", first, "project/create", {"id": "bad", "title": "No", "description": "No"})["ok"])
        self.assertCode("UNAUTHENTICATED", self.rpc, "agent-a", second, "status")
        self.owner_rpc("access/revoke", {"principal": "agent-a", "scope": "alpha", "permission": "read"})
        self.assertFalse(self.rpc("agent-a", first, "project/get", {"id": "alpha"})["ok"])
        rc, result = self.cli("token-revoke", "--root", self.root, "--principal", "agent-a")
        self.assertEqual(rc, 0)
        self.assertTrue(result["result"]["revoked"])
        self.assertCode("UNAUTHENTICATED", self.rpc, "agent-a", first, "status")

    def test_token_rotation_and_file_validation(self):
        old, p1 = self.issue("worker")
        p2 = self.dir / "new.credential"
        self.assertCode("TOKEN_EXISTS", self.registry.issue, "worker", p2)
        self.assertFalse(p2.exists())
        self.registry.issue("worker", p2, rotate=True)
        replacement = read_token(p2)
        self.assertNotEqual(old, replacement)
        self.assertEqual(read_token(p1), old)
        self.assertCode("UNAUTHENTICATED", self.rpc, "worker", old, "status")
        self.assertTrue(self.rpc("worker", replacement, "status")["ok"])
        self.assertCode("TOKEN_EXISTS", self.registry.issue, "worker", p1, rotate=True)
        self.assertTrue(self.rpc("worker", replacement, "status")["ok"])
        p2.chmod(0o644)
        self.assertCode("TOKEN_FILE", read_token, p2)
        p2.chmod(0o600)
        alias = self.dir / "token-link"
        alias.symlink_to(p2)
        self.assertCode("TOKEN_FILE", read_token, alias)
        self.assertCode("TOKEN_FILE", self.registry.issue, "bad", self.root / "danger")
        self.assertCode("SECRET_REJECTED", self.rpc, "owner", self.owner, "project/create",
                        {"id": "leak", "title": "Token " + old, "description": "invalid"})
        self.assertFalse(self.rpc("owner", self.owner, "project/get", {"id": "leak"})["ok"])

    def test_registry_revoke_waits_for_active_call(self):
        token, _ = self.issue("worker")
        entered = threading.Event()
        release = threading.Event()
        revoked = threading.Event()
        errors = []

        def caller():
            try:
                with self.registry.authenticate("worker", token):
                    entered.set()
                    if not release.wait(5):
                        raise RuntimeError("timeout")
            except BaseException as exc:
                errors.append(exc)

        def revoker():
            try:
                self.registry.revoke("worker")
                revoked.set()
            except BaseException as exc:
                errors.append(exc)

        t = threading.Thread(target=caller)
        t.start()
        self.assertTrue(entered.wait(2))
        v = threading.Thread(target=revoker)
        v.start()
        try:
            self.assertFalse(revoked.wait(0.1))
        finally:
            release.set()
            t.join(5)
            v.join(5)
        self.assertFalse(errors)
        self.assertTrue(revoked.is_set())
        self.assertCode("UNAUTHENTICATED", self.rpc, "worker", token, "status")

    def test_strict_json_and_handler(self):
        for invalid in (b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":1e999}', b'\xff'):
            self.assertCode("INVALID_JSON", json_decode, invalid)

        def frame(data):
            output = BytesIO()
            fake = SimpleNamespace(rfile=BytesIO(data), wfile=output,
                                   request=SimpleNamespace(settimeout=lambda _: None),
                                   server=SimpleNamespace(root=self.root, registry=self.registry))
            _Handler.handle(fake)
            raw = output.getvalue()
            self.assertNotIn(self.owner.encode(), raw)
            return json.loads(raw)

        envelope = {"principal": "owner", "token": self.owner, "method": "status", "args": {}}
        good = frame(json_encode(envelope) + b"\n")
        self.assertEqual(good["result"]["principal"], "owner")
        self.assertEqual(frame(b"{}")["error"]["code"], "INVALID_REQUEST")
        self.assertEqual(frame(b"{}\n")["error"]["code"], "INVALID_REQUEST")
        self.assertEqual(frame(b"{" * (MAX_REQUEST + 1))["error"]["code"], "REQUEST_TOO_LARGE")
        self.assertEqual(frame(b'{"a":1,"a":2}\n')["error"]["code"], "INVALID_JSON")
        envelope["token"] = "uam1_" + "x" * 43
        self.assertEqual(frame(json_encode(envelope) + b"\n")["error"]["code"], "UNAUTHENTICATED")

    def test_socket_path_refuses_insecure_parent_or_existing_file(self):
        directory = self.dir / "insecure"
        directory.mkdir(mode=0o700)
        directory.chmod(0o777)
        self.assertCode("SOCKET_PARENT", _socket_path, directory / "sock", 0o600)
        self.assertCode("SOCKET_PARENT", _socket_path, directory / "sock", 0o660)
        marker = self.dir / "marker"
        marker.write_text("do not delete")
        self.assertCode("SOCKET_EXISTS", _socket_path, marker, 0o600)
        self.assertEqual(marker.read_text(), "do not delete")
        self.assertCode("SOCKET_MODE", _socket_path, self.dir / "socket", 0o666)

    def test_cli_backup_restore_no_auth_if_available(self):
        dst = self.dir / "backup"
        rc, out = self.cli("backup", "create", "--root", self.root, "--destination", dst)
        self.assertEqual(rc, 0, out)
        self.assertFalse((dst / "auth.json").exists())
        rc, out = self.cli("backup", "verify", "--source", dst)
        self.assertEqual(rc, 0, out)
        restored = self.dir / "restored"
        rc, out = self.cli("backup", "restore", "--source", dst, "--destination", restored)
        self.assertEqual(rc, 0, out)
        self.assertFalse((restored / "auth.json").exists())
        self.assertCode("AUTH_CONFIG", Registry(restored).check)
        fresh_cred = self.dir / "restored-owner.credential"
        rc, out = self.cli("token-issue", "--root", restored, "--principal", "owner", "--token-file", fresh_cred)
        self.assertEqual(rc, 0, out)
        fresh = read_token(fresh_cred)
        self.assertNotEqual(fresh, self.owner)
        other = Registry(restored)
        with self.assertRaises(TransportError):
            with other.authenticate("owner", self.owner):
                self.fail("Old credential accepted on restored root")
        status = _handle_request({"principal": "owner", "token": fresh, "method": "status", "args": {}}, restored, other)
        self.assertTrue(status["ok"] and status["result"]["quarantined"])

    def test_live_unix_socket_subprocess(self):
        try:
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            probe.close()
        except OSError as exc:
            if exc.errno in (errno.EPERM, errno.EACCES, errno.EAFNOSUPPORT) and os.environ.get("UAM_REQUIRE_SOCKET") != "1":
                self.skipTest(f"Execution environment denies AF_UNIX socket creation (errno={exc.errno})")
            raise
        socket_path = self.dir / "socket"
        command = [sys.executable, "-m", "uam", "serve", "--root", str(self.root), "--socket", str(socket_path)]
        service = subprocess.Popen(command, cwd=Path(__file__).resolve().parents[1], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 5
            while not socket_path.exists() and service.poll() is None and time.monotonic() < deadline:
                time.sleep(0.025)
            self.assertTrue(socket_path.exists(), "Expected local service socket")
            self.assertEqual(stat.S_IMODE(socket_path.stat().st_mode), 0o600)
            out = request(socket_path, "owner", self.owner, "status", {})
            self.assertTrue(out["ok"])
            rc, out = self.cli("call", "--socket", socket_path, "--principal", "owner", "--token-file", self.ownerfile,
                               "project/create", "--stdin", data=json_encode({"id":"first","title":"Вторая модель","description":"synthetic"}))
            self.assertEqual(rc, 0, out)
            self.assertTrue(out["ok"])
            token, _ = self.issue("worker")
            self.assertFalse(request(socket_path, "worker", token, "project/get", {"id":"first"})["ok"])
            self.assertTrue(request(socket_path, "owner", self.owner, "access/grant", {"principal":"worker","scope":"first","permission":"read"})["ok"])
            self.assertTrue(request(socket_path, "worker", token, "project/get", {"id":"first"})["ok"])
            self.registry.revoke("worker")
            self.assertEqual(request(socket_path, "worker", token, "status", {})["error"]["code"], "UNAUTHENTICATED")
        finally:
            if service.poll() is None:
                service.send_signal(signal.SIGTERM)
            stdout, stderr = service.communicate(timeout=10)
        self.assertEqual(service.returncode, 0, (stdout, stderr))
        self.assertNotIn(self.owner.encode(), stdout + stderr)
        self.assertFalse(socket_path.exists())


if __name__ == "__main__":
    unittest.main()
