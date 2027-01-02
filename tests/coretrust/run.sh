#!/bin/sh
# The certificate verifier (src/coretrust.c) against chains of our own, made with openssl: run.sh [WORKDIR]
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
W="${1:-$(mktemp -d)}"; mkdir -p "$W"
cc -Wall -Wextra -Werror -O2 -DDCT_USER -include stdbool.h -include stddef.h -include stdint.h -o "$W/ct" "$HERE/../../src/coretrust.c" "$HERE/ct.c" -lcrypto

cat > "$W/ext" <<'CONF'
[ca]
basicConstraints=critical,CA:TRUE
[software]
basicConstraints=critical,CA:FALSE
1.2.840.113635.100.6.22=DER:0500
[store]
basicConstraints=critical,CA:FALSE
1.2.840.113635.100.6.1.9=DER:0500
[devid]
basicConstraints=critical,CA:FALSE
1.2.840.113635.100.6.1.13=DER:0500
[plain]
basicConstraints=critical,CA:FALSE
CONF
key() { openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$W/$1.key" 2>/dev/null; }
issue() {	# name issuer section
	key "$1"
	openssl req -new -key "$W/$1.key" -subj "/CN=$1" -out "$W/$1.csr"
	openssl x509 -req -sha256 -in "$W/$1.csr" -CA "$W/$2.pem" -CAkey "$W/$2.key" -CAcreateserial -days 30 -extfile "$W/ext" -extensions "$3" -out "$W/$1.pem" 2>/dev/null
}
key root
openssl req -new -x509 -sha256 -key "$W/root.key" -subj /CN=root -days 30 -addext basicConstraints=critical,CA:TRUE -out "$W/root.pem"
openssl x509 -in "$W/root.pem" -outform DER -out "$W/root.der"
issue inter root ca
issue software inter software
issue store inter store
issue devid inter devid
issue plain inter plain
issue child plain software	# issued by a certificate that is no authority
printf 'a code directory' > "$W/cd"
printf 'another code directory' > "$W/cd2"

sign() {	# leaf digest extra-certificates...
	leaf="$1"; md="$2"; shift 2
	cat "$@" > "$W/chain.pem"
	openssl cms -sign -binary -md "$md" -nosmimecap -in "$W/cd" -signer "$W/$leaf.pem" -inkey "$W/$leaf.key" -certfile "$W/chain.pem" -outform DER -out "$W/$leaf.cms"
}
fail=0
expect() {	# wanted arguments...
	want="$1"; shift
	got="$("$W/ct" "$@")" || :
	if [ "$got" = "$want" ]; then echo "ok: $want"; else echo "FAIL: wanted '$want', got '$got' ($*)"; fail=1; fi
}
for l in software store devid plain; do sign $l sha256 "$W/inter.pem" "$W/root.pem"; done
expect "apple software" -r "$W/software.cms" "$W/cd" "$W/root.der"
expect "app store" -r "$W/store.cms" "$W/cd" "$W/root.der"
expect "developer id" -r "$W/devid.cms" "$W/cd" "$W/root.der"
expect "apple issued" -r "$W/plain.cms" "$W/cd" "$W/root.der"
expect "other" -r "$W/software.cms" "$W/cd"
expect "the certificate signature is of another code directory" -r "$W/software.cms" "$W/cd2" "$W/root.der"
sign software sha384 "$W/inter.pem" "$W/root.pem"
expect "apple software" -r "$W/software.cms" "$W/cd" "$W/root.der"
sign child sha256 "$W/plain.pem" "$W/inter.pem" "$W/root.pem"
expect "other" -r "$W/child.cms" "$W/cd" "$W/root.der"
# a changed signature value (the last bytes of the file)
sign software sha256 "$W/inter.pem" "$W/root.pem"
python3 - "$W/software.cms" <<'PY'
import sys
d = bytearray(open(sys.argv[1], 'rb').read()); d[-5] ^= 1; open(sys.argv[1], 'wb').write(d)
PY
expect "the certificate signature is wrong" -r "$W/software.cms" "$W/cd" "$W/root.der"
[ $fail = 0 ] && echo "coretrust: all right"
exit $fail
