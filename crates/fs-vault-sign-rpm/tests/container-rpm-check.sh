#!/bin/bash
# The check of a package signed by fs-vault-sign-rpm with the rpm tool itself, inside a throwaway Fedora container without network:
#   container-rpm-check.sh <public-key.asc> <signed.rpm> <other-public-key.asc>
# Three rows: (1) the key of the vault imported, `rpm -K` and `rpmkeys --checksig` say "digests signatures OK"; (2) a copy with one
# payload byte changed is refused; (3) with only another key in the database the signature is refused. Nothing touches the host's
# rpm database: the keys go into the container's own database (and a second private one for row 3). Exit 0 when all three hold.
# No `set -e`: every row runs and prints its output.

if [ "$#" -ne 3 ]; then
  echo "usage: container-rpm-check.sh <public-key.asc> <signed.rpm> <other-public-key.asc>" >&2
  exit 2
fi
for file in "$@"; do
  [ -f "$file" ] || { echo "missing: $file" >&2; exit 2; }
done
image="${FS_RPM_CHECK_IMAGE:-registry.fedoraproject.org/fedora:latest}"

podman run --rm --network=none \
  -v "$(realpath "$1")":/check/key.asc:ro,Z \
  -v "$(realpath "$2")":/check/signed.rpm:ro,Z \
  -v "$(realpath "$3")":/check/other-key.asc:ro,Z \
  "$image" bash -c '
failed=0
rpm --version
echo "== row 1: the vault key, the signed package"
rpmkeys --import /check/key.asc
rpm -K /check/signed.rpm; first=$?
line=$(rpmkeys --checksig /check/signed.rpm); second=$?
echo "$line"
if [ "$first" -eq 0 ] && [ "$second" -eq 0 ] && [[ "$line" == *"digests signatures OK"* ]]; then echo "row 1 PASS"; else echo "row 1 FAIL"; failed=1; fi

echo "== row 2: one payload byte changed"
cp /check/signed.rpm /root/tampered.rpm
size=$(stat -c %s /root/tampered.rpm)
last=$(od -An -tu1 -j $((size - 1)) -N1 /root/tampered.rpm | tr -d " ")
printf "\\$(printf %o $((last ^ 1)))" | dd of=/root/tampered.rpm bs=1 seek=$((size - 1)) conv=notrunc status=none
rpmkeys --checksig /root/tampered.rpm; code=$?
if [ "$code" -ne 0 ]; then echo "row 2 PASS (refused, exit $code)"; else echo "row 2 FAIL"; failed=1; fi

echo "== row 3: only another key"
mkdir -p /root/otherdb
rpmkeys --dbpath /root/otherdb --import /check/other-key.asc
rpmkeys --dbpath /root/otherdb --checksig /check/signed.rpm; code=$?
if [ "$code" -ne 0 ]; then echo "row 3 PASS (refused, exit $code)"; else echo "row 3 FAIL"; failed=1; fi
exit $failed
'
