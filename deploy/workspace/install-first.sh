#!/bin/bash
# Owner-run initial installation only; no existing state or configuration replaced.
set -euo pipefail
umask 077
if [[ $EUID != 0 || $# != 2 || ! $2 =~ ^[0-9a-f]{64}$ ]]; then
    echo 'Usage: sudo bash install-first.sh /absolute/source.tar.gz expected_sha256' >&2
    exit 2
fi
archive=$1
digest=$2
state=/var/lib/uam-workspace
root=/opt/uam-workspace
user=uam-workspace
publish=/var/lib/uam-publish
view=/var/lib/uam-index-view
units=(uam-workspace.service uam-workspace-api.service uam-workspace-projection.service uam-workspace-publish.service uam-workspace-publish.timer uam-workspace-backup.service uam-workspace-backup.timer)
absent() { test ! -e "$1" && test ! -L "$1"; }
private_dir() { test -d "$1" && test ! -L "$1" && test "$(stat -c '%U:%a' "$1")" = "$user:700"; }
private_file() { test -f "$1" && test ! -L "$1" && test "$(stat -c '%U:%a:%h' "$1")" = "$user:600:1"; }
getent passwd "$user" >/dev/null
test -d "$state" && test ! -L "$state" && test "$(stat -c '%U' "$state")" = "$user"
for d in credentials catalog authority; do private_dir "$state/$d"; done
for d in catalog authority; do test -z "$(find "$state/$d" -mindepth 1 -maxdepth 1 -print -quit)"; done
for f in source_ed25519 github_known_hosts github.token; do private_file "$state/credentials/$f"; done
for p in "$root" "$publish" "$view" "$state/source.json" "$state/source.git" "$state/backups" "$state/authority-credentials"; do absent "$p"; done
! getent passwd uam-publish >/dev/null
! getent group uam-clients >/dev/null
for unit in "${units[@]}"; do absent "/etc/systemd/system/$unit"; done
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
install -m 0600 "$archive" "$stage/code.tar.gz"
printf '%s  %s\n' "$digest" "$stage/code.tar.gz" | sha256sum -c -
mkdir "$stage/source"
/usr/bin/python3 - "$stage/code.tar.gz" "$stage/source" <<'PY'
import sys,tarfile
from pathlib import PurePosixPath
with tarfile.open(sys.argv[1],"r:gz") as t:
    for m in t.getmembers():
        p=PurePosixPath(m.name)
        if p.is_absolute() or ".." in p.parts or not (m.isfile() or m.isdir()):
            raise SystemExit("Unsafe source archive")
    t.extractall(sys.argv[2], filter="data")
PY
cd "$stage/source"
sha256sum -c SHA256SUMS >/dev/null
/usr/bin/python3 -c 'import sqlite3,sys; assert sys.version_info >= (3,12); c=sqlite3.connect(":memory:"); c.execute("CREATE VIRTUAL TABLE t USING fts5(x)")'
# All new root-controlled code and fixed service configuration; no existing product directories.
install -d -m 0755 "$root"
cp -a -- "$stage/source" "$root/current"
chown -R root:root "$root/current"
chmod -R a+rX,go-w "$root/current"
useradd --system --user-group --home-dir "$publish" --create-home --shell /usr/sbin/nologin uam-publish
groupadd --system uam-clients
chmod 0700 "$publish"
install -d -m 0700 -o uam-publish -g uam-publish "$publish/credentials"
# Move only newly provisioned repository-scoped publication credential. Source
# poller thereafter holds a read-only deploy key and no write bearer credential.
mv -- "$state/credentials/github.token" "$publish/credentials/github.token"
chown uam-publish:uam-publish "$publish/credentials/github.token"
chmod 0600 "$publish/credentials/github.token"
install -d -m 2750 -o "$user" -g uam-publish "$view"
install -d -m 0700 -o "$user" -g "$user" "$state/backups" "$state/source.git" "$state/authority-credentials"
runuser -u "$user" -- git -C "$state/source.git" init --bare --initial-branch=master >/dev/null
runuser -u "$user" -- git -C "$state/source.git" remote add origin git@github.com:Phonezzzz/Agent-Workspace.git
cat > "$stage/source.json" <<'JSON'
{"repo_path":"/var/lib/uam-workspace/source.git","repo":"Phonezzzz/Agent-Workspace","branch":"master","projects":{"SlavikAI":"slavikai"},"fetch":true,"origin_url":"git@github.com:Phonezzzz/Agent-Workspace.git","ssh_key_file":"/var/lib/uam-workspace/credentials/source_ed25519","ssh_known_hosts_file":"/var/lib/uam-workspace/credentials/github_known_hosts"}
JSON
install -m 0600 -o "$user" -g "$user" "$stage/source.json" "$state/source.json"
cd "$root/current"
runuser -u "$user" -- /usr/bin/python3 -m uam init --root "$state/authority" --owner-token-file "$state/authority-credentials/owner.token" >/dev/null
runuser -u "$user" -- /usr/bin/python3 -c 'from uam.store import Store; Store("/var/lib/uam-workspace/authority").call("owner","project/create",{"id":"slavikai","title":"SlavikAI","description":"Shared project knowledge"})'
for unit in "${units[@]}"; do
    if [[ $unit = uam-workspace-publish.service ]]; then
        sed "s/@SOURCE_UID@/$(id -u "$user")/g" "$root/current/deploy/workspace/$unit" > "$stage/$unit"
        install -m 0644 "$stage/$unit" "/etc/systemd/system/$unit"
    else
        install -m 0644 "$root/current/deploy/workspace/$unit" "/etc/systemd/system/$unit"
    fi
done
# Only read/index and protected local API initially; publisher and backup timers
# are separate operator-controlled activation following verified initial poll.
systemctl daemon-reload
systemctl enable --now uam-workspace.service uam-workspace-api.service
printf 'Installed initial source/index and local API. Publisher and backup timers NOT enabled.\n'
