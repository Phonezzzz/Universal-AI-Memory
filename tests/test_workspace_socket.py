"""Scoped broker wire tests: no host changes or external connections."""
import errno
import io
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest

from uam.server import initialize, Registry, read_token
from uam.store import Store
from uam.workspace_catalog import Catalog
from integrations.workspace_socket import (
    Broker, SocketClient, broker_server, handle, MAX_REQUEST_BYTES,
)

class BrokerTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base=Path(temp.name)
        self.root=self.base/"state"
        self.owner=self.base/"owner.token"
        initialize(self.root,self.owner)
        self.token_file=self.base/"agent.token"
        self.reg=Registry(self.root)
        self.reg.issue("agent",self.token_file)
        self.token=read_token(self.token_file)
        self.store=Store(self.root)
        for project in ("alpha","beta"):
            self.store.call("owner","project/create",{"id":project,"title":project,"description":"Fixture"})
        self.store.call("owner","access/grant",{"principal":"agent","scope":"alpha","permission":"read"})
        self.catalog=self.base/"catalog.sqlite3"
        Catalog(self.catalog,create=True)
        self.broker=Broker(self.root,self.catalog)
        self.sockdir=self.base/"socket"
        self.sockdir.mkdir(mode=0o750)
        self.path=self.sockdir/"workspace.sock"

    def envelope(self,**changes):
        return {"principal":"agent","token":self.token,"method":"workspace/status","args":{"project":"alpha"},**changes}

    def assertCode(self,result,code):
        self.assertFalse(result["ok"],result)
        self.assertEqual(result["error"]["code"],code)
        self.assertNotIn(self.token,json.dumps(result))

    def test_scoped_dispatch_auth_revoke_and_no_generic_methods(self):
        self.assertTrue(self.broker.request(self.envelope())["ok"])
        self.assertCode(self.broker.request(self.envelope(token="wrong")),"UNAUTHENTICATED")
        self.assertCode(self.broker.request(self.envelope(principal="owner",token=read_token(self.owner))),"UNAUTHENTICATED")
        self.assertCode(self.broker.request(self.envelope(args={"project":"beta"})),"NOT_FOUND_OR_DENIED")
        self.assertCode(self.broker.request(self.envelope(method="access/grant")),"METHOD_NOT_ALLOWED")
        self.assertCode(self.broker.request(self.envelope(root="/etc")),"INVALID_REQUEST")
        self.reg.revoke("agent")
        self.assertCode(self.broker.request(self.envelope()),"UNAUTHENTICATED")

    def test_bounded_wire_duplicate_keys_and_invalid_frame(self):
        cases=[(b"x"*(MAX_REQUEST_BYTES+1),"REQUEST_TOO_LARGE"),
               (b'{"principal":"agent","principal":"owner"}\n',"INVALID_JSON"),
               (json.dumps(self.envelope()).encode(),"INVALID_REQUEST")]
        for line,code in cases:
            reply=handle(self.broker,io.BytesIO(line))
            self.assertCode(reply,code)

    def test_untrusted_inode_and_oversized_client_never_connect(self):
        from unittest.mock import patch
        self.path.write_text("not a socket")
        client=SocketClient(self.path,"agent",self.token_file,service_uid=os.geteuid())
        with patch("integrations.workspace_socket.socket.socket") as connect:
            self.assertCode(client.request({"method":"workspace/status","args":{"project":"alpha"}}),"UNTRUSTED_SOCKET")
            self.assertCode(client.request({"method":"workspace/search","args":{"project":"alpha","query":"x"*(MAX_REQUEST_BYTES+1)}}),"REQUEST_TOO_LARGE")
            self.assertCode(client.request({"method":"access/grant","args":{}}),"METHOD_NOT_ALLOWED")
            connect.assert_not_called()

    def test_stale_path_and_group_writable_parent_refused_before_socket(self):
        from uam.server import TransportError
        self.path.write_text("preserve")
        with self.assertRaises(TransportError):
            broker_server(self.broker,self.path)
        self.assertEqual(self.path.read_text(),"preserve")
        self.path.unlink()
        self.sockdir.chmod(0o770)
        with self.assertRaises(TransportError):
            broker_server(self.broker,self.path)
        self.assertFalse(self.path.exists())

    def test_real_socket_roundtrip_permission_and_revoke(self):
        try:
            server=broker_server(self.broker,self.path)
        except OSError as exc:
            if exc.errno==errno.EPERM and os.getenv("UAM_REQUIRE_SOCKET")!="1":
                self.skipTest("AF_UNIX EPERM in environment")
            raise
        self.addCleanup(server.server_close)
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        self.addCleanup(thread.join,5)
        self.addCleanup(server.shutdown)
        client=SocketClient(self.path,"agent",self.token_file,service_uid=os.geteuid())
        self.assertEqual(self.path.stat().st_mode & 0o777,0o660)
        self.assertTrue(client.request({"method":"workspace/status","args":{"project":"alpha"}})["ok"])
        self.assertCode(client.request({"method":"workspace/status","args":{"project":"beta"}}),"NOT_FOUND_OR_DENIED")
        bad=SocketClient(self.path,"agent",self.token_file,service_uid=os.geteuid()+1)
        self.assertCode(bad.request({"method":"workspace/status","args":{"project":"alpha"}}),"UNTRUSTED_SOCKET")
        self.reg.revoke("agent")
        self.assertCode(client.request({"method":"workspace/status","args":{"project":"alpha"}}),"UNAUTHENTICATED")
