"""Unix-only broker for scoped workspace knowledge.

Operator runs serve as the service UID, in a pre-existing, service-owned
2750 or 0750 socket directory; 0660 socket, no group write to parent.
Agents separately receive a private 0600 credential file and the expected
service UID. Never give agents service-UID shells or access to the state/
catalog directories. Client supports plain NDJSON or --mcp JSON-RPC stdio.
No listener on TCP, no automatic retry, no stale socket deletion.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import socket
import socketserver
import stat
import struct
import sys
import threading
from typing import Any

from integrations.workspace_access import (
    WorkspaceAccess, WorkspaceMCP, run_stdio, run_mcp_stdio,
    MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, METHODS,
)
from uam.server import (
    Registry, TransportError, error, json_decode, json_encode, read_token,
    _Server, _socket_path, READ_TIMEOUT, CALL_TIMEOUT, MAX_CONCURRENT,
)
from uam.store import Store


class Broker:
    def __init__(self, root: str | Path, catalog: str | Path):
        # The paths are service operator configuration, never request fields.
        self.root = Path(root)
        self.catalog = Path(catalog)
        Registry(self.root).check()
        Store(self.root, create=False)
        self.access = WorkspaceAccess(self.root, self.catalog, "broker-placeholder", Path("/dev/null"))

    def request(self, obj: Any) -> dict:
        if not isinstance(obj, dict) or set(obj) != {"principal","token","method","args"}:
            return error("INVALID_REQUEST","Expected principal, token, method and args")
        return self.access.request_with_token({"method":obj["method"],"args":obj["args"]},
                                              obj["principal"],obj["token"])


def handle(broker: Broker, incoming) -> dict:
    try:
        data = incoming.readline(MAX_REQUEST_BYTES + 1)
        if len(data) > MAX_REQUEST_BYTES:
            return error("REQUEST_TOO_LARGE","Request exceeds maximum size")
        if not data or not data.endswith(b"\n"):
            return error("INVALID_REQUEST","Expected one newline-delimited UTF-8 JSON request")
        return broker.request(json_decode(data))
    except TransportError as exc:
        return error(exc.code, exc.message)
    except TimeoutError:
        return error("TIMEOUT","Request timed out; reconcile a mutation before retry")
    except Exception:
        return error("INTERNAL","Workspace request failed; reconcile a mutation before retry")


class _Handler(socketserver.StreamRequestHandler):
    timeout = READ_TIMEOUT

    def handle(self):
        reply = handle(self.server.broker, self.rfile)
        try:
            payload = json_encode(reply)+b"\n"
            if len(payload) > MAX_RESPONSE_BYTES:
                payload = json_encode(error("RESPONSE_TOO_LARGE","No partial response; reconcile a mutation before retry"))+b"\n"
            self.request.settimeout(CALL_TIMEOUT)
            self.wfile.write(payload)
            self.wfile.flush()
        except (OSError,ValueError,TypeError,UnicodeError,RecursionError):
            return


class WorkspaceServer(_Server):
    """Reuse core bounded concurrent slots and no-traceback error handling."""
    def __init__(self, path: Path, broker: Broker):
        self.broker = broker
        self.slots = threading.BoundedSemaphore(MAX_CONCURRENT)
        self.path = path
        self.identity = None
        socketserver.UnixStreamServer.__init__(self,str(path),_Handler,bind_and_activate=False)

    def server_close(self):
        super().server_close()
        if self.identity:
            try:
                now = self.path.lstat()
                if self.identity == (now.st_dev,now.st_ino) and stat.S_ISSOCK(now.st_mode):
                    self.path.unlink()
            except FileNotFoundError:
                pass


def broker_server(broker: Broker, socket_path: str | Path) -> WorkspaceServer:
    path = _socket_path(socket_path,0o660)
    server = WorkspaceServer(path,broker)
    try:
        # Bind under a restrictive umask even before chmod. CLI runs single
        # service startup; library callers must avoid concurrent umask changes.
        previous = os.umask(0o077)
        try:
            server.server_bind()
        finally:
            os.umask(previous)
        st = path.lstat()
        server.identity = (st.st_dev,st.st_ino)
        path.chmod(0o660)
        server.server_activate()
        return server
    except BaseException:
        server.server_close()
        raise


class SocketClient:
    """Agent-side proxy; only the configured token file and socket are used."""
    def __init__(self, socket_path: str | Path, principal: str, token_file: str | Path,
                 *, service_uid: int):
        self.socket = Path(socket_path).absolute()
        self.principal = principal
        self.token_file = Path(token_file)
        self.service_uid = service_uid

    def request(self, req: Any) -> dict:
        if (not isinstance(req,dict) or set(req) != {"method","args"}
                or not isinstance(req["method"],str) or not isinstance(req["args"],dict)):
            return error("INVALID_ARGUMENT","Expected exactly method and args")
        if req["method"] not in METHODS:
            return error("METHOD_NOT_ALLOWED","Workspace adapter method not exposed")
        if self.principal == "owner":
            return error("UNAUTHENTICATED","Owner administrative principal is not exposed")
        sent = False
        try:
            payload = json_encode({"principal":self.principal,"token":read_token(self.token_file),**req})+b"\n"
            if len(payload)>MAX_REQUEST_BYTES:
                return error("REQUEST_TOO_LARGE","Request exceeds maximum size")
            st, parent = self.socket.lstat(), self.socket.parent.lstat()
            if (not stat.S_ISSOCK(st.st_mode) or not stat.S_ISDIR(parent.st_mode)
                    or st.st_uid != self.service_uid or parent.st_uid != self.service_uid
                    or stat.S_IMODE(st.st_mode) != 0o660 or stat.S_IMODE(parent.st_mode) & 0o027
                    or not hasattr(socket,"SO_PEERCRED")):
                return error("UNTRUSTED_SOCKET","Socket is not securely configured; no credential sent")
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
                conn.settimeout(CALL_TIMEOUT)
                conn.connect(str(self.socket))
                _,peer_uid,_ = struct.unpack("3i",conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize("3i")))
                if peer_uid != self.service_uid:
                    return error("UNTRUSTED_SOCKET","Socket peer UID mismatch; no credential sent")
                sent = True
                conn.sendall(payload)
                with conn.makefile("rb") as stream:
                    response = stream.readline(MAX_RESPONSE_BYTES+1)
            if len(response)>MAX_RESPONSE_BYTES or not response.endswith(b"\n"):
                raise TransportError("OUTCOME_UNKNOWN","Missing or oversized response; reconcile before retry")
            try:
                result=json_decode(response)
            except TransportError as exc:
                raise TransportError("OUTCOME_UNKNOWN","Invalid response; reconcile before retry") from exc
            if (not isinstance(result,dict) or type(result.get("ok")) is not bool
                    or (result["ok"] and set(result)!={"ok","result"})
                    or (not result["ok"] and (set(result)!={"ok","error"}
                        or not isinstance(result["error"],dict)
                        or not isinstance(result["error"].get("code"),str)
                        or not isinstance(result["error"].get("message"),str)))):
                return error("OUTCOME_UNKNOWN","Malformed response; reconcile before retry")
            return result
        except TransportError as exc:
            return error(exc.code,exc.message)
        except OSError:
            return error("OUTCOME_UNKNOWN" if sent else "UNAVAILABLE",
                         "Dispatch may have begun; reconcile before retry" if sent else "No request sent")
        except (ValueError,TypeError,UnicodeError,RecursionError):
            return error("OUTCOME_UNKNOWN" if sent else "INVALID_REQUEST",
                         "Dispatch may have begun; reconcile before retry" if sent else "Invalid request")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="mode",required=True)
    serve=sub.add_parser("serve")
    for key in ("root","catalog","socket"):
        serve.add_argument("--"+key,required=True,type=Path)
    client=sub.add_parser("client")
    client.add_argument("--socket",required=True,type=Path)
    client.add_argument("--service-uid",required=True,type=int)
    client.add_argument("--principal",required=True)
    client.add_argument("--token-file",required=True,type=Path)
    client.add_argument("--mcp",action="store_true")
    args=parser.parse_args()
    os.umask(0o077)
    if args.mode=="serve":
        try:
            with broker_server(Broker(args.root,args.catalog),args.socket) as server:
                server.serve_forever(poll_interval=0.25)
        except KeyboardInterrupt:
            return 0
        except (OSError,TransportError):
            print("Workspace socket service unavailable; inspect operator configuration.",file=sys.stderr)
            return 1
    else:
        if args.principal=="owner" or args.service_uid<0:
            parser.error("A non-owner principal and nonnegative fixed service UID are required")
        proxy=SocketClient(args.socket,args.principal,args.token_file,service_uid=args.service_uid)
        if args.mcp:
            run_mcp_stdio(WorkspaceMCP(proxy),sys.stdin.buffer,sys.stdout.buffer)
        else:
            run_stdio(proxy,sys.stdin.buffer,sys.stdout.buffer)
    return 0


if __name__=="__main__":
    raise SystemExit(main())
