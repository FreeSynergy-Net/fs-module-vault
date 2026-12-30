#!/bin/bash
# The check of an apt Release signed by fs-vault-sign-deb with apt itself, inside throwaway containers without network:
#   container-deb-check.sh <fs-vault-sign-deb binary> <proof-dir>
# Step 1 (Debian container): a one-package repository is made by hand: a .deb built with dpkg-deb (unsigned, as apt practice is),
# its Packages entry, dists/stable/Release with the SHA256 of the index. Step 2 (this host, the TOOL): two TEST vaults in
# <proof-dir>/vault and <proof-dir>/other-vault (made on the first use); the vault signs Release into InRelease and Release.gpg.
# Step 3 (Debian container): four rows with sqv (the verifier apt 3 uses) and apt-get against the file: repository with
# Signed-By = the vault's public key: (1) the good signature is accepted, apt-get update and install work; (2) one changed byte in
# InRelease is refused; (3) another key is refused; (4) Release.gpg alone verifies Release (sqv and apt without InRelease).
# Step 4 (Fedora container): the same files with gpgv of GnuPG (a second verifier). Exit 0 when every row holds.
# Keys: only the PUBLIC keys enter the containers; no keyring of the host is read or changed. No `set -e`: every row runs.

if [ "$#" -ne 2 ]; then
  echo "usage: container-deb-check.sh <fs-vault-sign-deb binary> <proof-dir>" >&2
  exit 2
fi
tool=$(realpath "$1")
proof=$(realpath -m "$2")
[ -x "$tool" ] || { echo "missing tool: $1" >&2; exit 2; }
[ -e "$proof/repo" ] && { echo "the proof folder holds a repo already: $proof/repo" >&2; exit 2; }
mkdir -p "$proof/repo"
debian="${FS_DEB_CHECK_IMAGE:-docker.io/library/debian:stable}"
fedora="${FS_GPGV_CHECK_IMAGE:-registry.fedoraproject.org/fedora:latest}"

echo "== step 1: the repository (dpkg-deb in $debian)"
podman run --rm --network=none -v "$proof/repo":/repo:Z "$debian" bash -c '
set -u
mkdir -p /build/DEBIAN /build/usr/share/fs-sign-probe /repo/pool/main/f/fs-sign-probe /repo/dists/stable/main/binary-amd64
echo "hello from the signing rows" > /build/usr/share/fs-sign-probe/hello.txt
printf "Package: fs-sign-probe\nVersion: 1.0.0\nArchitecture: all\nMaintainer: FreeSynergy <support@freesynergy.net>\nDescription: the package the signing rows install\n" > /build/DEBIAN/control
deb=pool/main/f/fs-sign-probe/fs-sign-probe_1.0.0_all.deb
dpkg-deb --root-owner-group -Zgzip --build /build "/repo/$deb" || exit 1
cd /repo
{ dpkg-deb -f "$deb"; echo "Filename: $deb"; echo "Size: $(stat -c %s "$deb")"; echo "SHA256: $(sha256sum "$deb" | cut -d" " -f1)"; } > dists/stable/main/binary-amd64/Packages
p=dists/stable/main/binary-amd64/Packages
{ echo "Origin: FreeSynergy"; echo "Label: FreeSynergy signing rows"; echo "Suite: stable"; echo "Codename: stable"
  echo "Date: $(date -u -R)"; echo "Architectures: amd64"; echo "Components: main"; echo "Description: the test repository of fs-vault-sign-deb"
  echo "SHA256:"; echo " $(sha256sum "$p" | cut -d" " -f1) $(stat -c %s "$p") main/binary-amd64/Packages"; } > dists/stable/Release
cat dists/stable/Release
' || { echo "step 1 FAILED"; exit 1; }

echo "== step 2: the vault signs (host tool, TEST vaults)"
"$tool" "$proof/vault" "$proof/repo/dists/stable/Release" "$proof/repo/dists/stable" || { echo "step 2 FAILED"; exit 1; }
mkdir -p "$proof/other"
printf 'Origin: other\nSuite: other\nSHA256:\n' > "$proof/other/Release"
"$tool" "$proof/other-vault" "$proof/other/Release" "$proof/other" > /dev/null || { echo "step 2 (other key) FAILED"; exit 1; }

echo "== step 3: sqv and apt ($debian)"
podman run --rm --network=none \
  -v "$proof/repo":/check/repo:ro,Z \
  -v "$proof/vault/public-key.asc":/check/key.asc:ro,Z \
  -v "$proof/other-vault/public-key.asc":/check/other-key.asc:ro,Z \
  "$debian" bash -c '
failed=0
apt --version; sqv --version
rm -f /etc/apt/sources.list.d/* /etc/apt/sources.list
cp -r /check/repo /srv/repo && chmod -R a+rX /srv/repo
cp /check/key.asc /check/other-key.asc /srv/ && chmod a+r /srv/*.asc
dist=/srv/repo/dists/stable
use() { printf "Types: deb\nURIs: file:/srv/repo\nSuites: stable\nComponents: main\nSigned-By: %s\n" "$1" > /etc/apt/sources.list.d/rows.sources; rm -rf /var/lib/apt/lists/*; }
update() { apt-get update 2>&1 | tee /root/update.log; code=${PIPESTATUS[0]}; ! grep -q -E "^(W|E): " /root/update.log && [ "$code" -eq 0 ]; }

echo "== row 1: the good signature"
sqv --keyring /srv/key.asc --cleartext --output /root/text "$dist/InRelease"; a=$?
[ "$(cat /root/text)" = "$(cat "$dist/Release")" ]; b=$?; [ $b -eq 0 ] && echo "the text sqv read = Release"
use /srv/key.asc; update; c=$?
apt-get install -y --no-install-recommends fs-sign-probe > /root/install.log 2>&1; d=$?
tail -2 /root/install.log; cat /usr/share/fs-sign-probe/hello.txt
if [ $a -eq 0 ] && [ $b -eq 0 ] && [ $c -eq 0 ] && [ $d -eq 0 ]; then echo "row 1 PASS"; else echo "row 1 FAIL ($a $b $c $d)"; failed=1; fi

echo "== row 2: one changed byte in InRelease"
sed -i "s/^Label: FreeSynergy signing rows$/Label: FreeSynergy signing rowS/" "$dist/InRelease"
grep -q "rowS" "$dist/InRelease" || echo "the byte was not changed"
sqv --keyring /srv/key.asc --cleartext --output /root/text2 "$dist/InRelease"; a=$?
use /srv/key.asc; update; c=$?
if [ $a -ne 0 ] && [ $c -ne 0 ]; then echo "row 2 PASS (refused: sqv exit $a, apt not clean)"; else echo "row 2 FAIL ($a $c)"; failed=1; fi
cp /check/repo/dists/stable/InRelease "$dist/InRelease"

echo "== row 3: another key"
sqv --keyring /srv/other-key.asc --cleartext --output /root/text3 "$dist/InRelease"; a=$?
sqv --keyring /srv/other-key.asc --signature-file "$dist/Release.gpg" "$dist/Release"; b=$?
use /srv/other-key.asc; update; c=$?
if [ $a -ne 0 ] && [ $b -ne 0 ] && [ $c -ne 0 ]; then echo "row 3 PASS (refused: sqv exit $a and $b, apt not clean)"; else echo "row 3 FAIL ($a $b $c)"; failed=1; fi

echo "== row 4: Release.gpg alone verifies Release"
sqv --keyring /srv/key.asc --signature-file "$dist/Release.gpg" "$dist/Release"; a=$?
rm "$dist/InRelease"
use /srv/key.asc; update; c=$?
printf "x" >> "$dist/Release"
sqv --keyring /srv/key.asc --signature-file "$dist/Release.gpg" "$dist/Release"; e=$?
if [ $a -eq 0 ] && [ $c -eq 0 ] && [ $e -ne 0 ]; then echo "row 4 PASS (a changed Release: sqv exit $e)"; else echo "row 4 FAIL ($a $c $e)"; failed=1; fi
exit $failed
'
debian_rows=$?

echo "== step 4: gpgv ($fedora)"
podman run --rm --network=none \
  -v "$proof/repo/dists/stable":/check/dist:ro,Z \
  -v "$proof/vault/public-key.asc":/check/key.asc:ro,Z \
  -v "$proof/other-vault/public-key.asc":/check/other-key.asc:ro,Z \
  "$fedora" bash -c '
failed=0
gpgv --version | head -1
mkdir -m 700 /root/gh
gpg --homedir /root/gh --batch -q --dearmor -o /root/key.pgp /check/key.asc
gpg --homedir /root/gh --batch -q --dearmor -o /root/other.pgp /check/other-key.asc
gpgv --homedir /root/gh --keyring /root/key.pgp --output /root/text /check/dist/InRelease; a=$?
gpgv --homedir /root/gh --keyring /root/key.pgp /check/dist/Release.gpg /check/dist/Release; b=$?
[ "$(cat /root/text)" = "$(cat /check/dist/Release)" ]; t=$?; [ $t -eq 0 ] && echo "the text gpgv read = Release"
gpgv --homedir /root/gh --keyring /root/other.pgp /check/dist/InRelease; c=$?
sed "s/^Label: FreeSynergy signing rows$/Label: FreeSynergy signing rowS/" /check/dist/InRelease > /root/changed
gpgv --homedir /root/gh --keyring /root/key.pgp /root/changed; d=$?
if [ $a -eq 0 ] && [ $b -eq 0 ] && [ $t -eq 0 ] && [ $c -ne 0 ] && [ $d -ne 0 ]; then echo "gpgv PASS"; else echo "gpgv FAIL ($a $b $t $c $d)"; failed=1; fi
exit $failed
'
gpgv_rows=$?
[ "$debian_rows" -eq 0 ] && [ "$gpgv_rows" -eq 0 ]
