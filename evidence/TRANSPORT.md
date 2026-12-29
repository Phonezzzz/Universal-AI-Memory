> Архив базовой квалификации/план испытаний. Утверждения о тогда ещё не проведённых live-тестах относятся к исходному этапу. Актуальный статус: [STATUS.md](../docs/STATUS.md).

# Local transport verification

Run in the isolated project directory:

```sh
python -m unittest discover -s tests -p test_transport.py -v
# On a host that permits local Unix sockets, require actual endpoint integration:
UAM_REQUIRE_SOCKET=1 python -m unittest discover -s tests -p test_transport.py -v
```

Observed on the cloud executor, Python 3.12.16: 7 PASS, 1 explicit skip. Passing checks cover real CLI subprocess initialization (0700 state root; 0600 DB, auth registry, lock and credential), backup creation / verification / restored-root credential reissue, scope permission denial and revocation, bearer mismatch / rotation, in-flight auth lock and revoke linearization, strict JSON and handler response processing, request size, credential-like content rejection, and secure socket path preconditions. Socket handler tests exercise the production request parser/registry/store using in-memory buffered streams; they are not a live socket integration test.

The local endpoint test was not executed: a minimal `socket.socket(AF_UNIX, SOCK_STREAM)` probe returned `PermissionError: [Errno 1] Operation not permitted` before bind. A standard scoped permission request attempted by the root also returned EPERM. No alternative bypass or external network was attempted. The test only skips this explicit platform denial by default; `UAM_REQUIRE_SOCKET=1` converts it into a failure so a host-side run cannot report a false pass. When the endpoint is available, the test starts an actual `python -m uam serve` subprocess, invokes `uam call` via subprocess and direct RPC helper, exercises grant/revocation on running server, then gracefully terminates and verifies socket cleanup.

No actual distinct OS account isolation, two-client application test, live server token dispatch, or target-machine deployment is established by these checks. Those are mandatory subsequent acceptance checks on an authorized host. In the single-UID cloud executor, all synthetic test processes could access their own temporary state directly; the security boundary relies on the service data root being owned exclusively by a distinct UID, a protected socket directory under trustworthy ancestors, and separately provisioned client credentials. An OS administrator/service UID can read the database directly by design. Auth registry and credential files are outside backup and open data exports.

The server transports one bounded, strict UTF-8 JSON frame (12 MiB request, 33 MiB response maximum). Direct or CLI input containing a recognizable `uam1_` bearer credential is rejected; arbitrary secrets and secrets encoded in opaque artifacts cannot be comprehensively detected. This is a conservative safety guard, not a substitute for keeping secrets out of knowledge. The server never retries a request; losing a response after dispatch yields an unknown outcome warning and requires state readback before replay. Store-side operation records authorize no external action.
