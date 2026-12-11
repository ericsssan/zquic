#!/usr/bin/env bash
# Regenerate the test PKI used by the certificate-verification tests (#86).
# Every key is P-256. Validity is ~100 years from generation time, so the
# tests pin their own clock for the expired / not-yet-valid cases.
#
#   root.der         test root CA                     (trust anchor in tests)
#   inter.der        intermediate CA, signed by root
#   leaf.der         localhost / 127.0.0.1 / ::1, signed by inter
#   leaf.scalar      leaf's raw 32-byte P-256 private scalar
#   other_root.der   a second, untrusted root CA
#   other_leaf.der   localhost leaf signed by other_root
#   other_leaf.scalar
#   forged.der       "victim.example" signed by leaf.der's key — leaf is not a
#                    CA, so a chain forged.der -> leaf -> inter must be rejected
#   forged.scalar
set -euo pipefail
cd "$(dirname "$0")"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
DAYS=36500

key() { openssl ecparam -name prime256v1 -genkey -noout -out "$T/$1.key"; }
scalar() { # raw 32-byte private scalar of a P-256 key
  openssl ec -in "$T/$1.key" -noout -text 2>/dev/null \
    | awk '/priv:/{f=1;next}/pub:/{f=0}f' | tr -d ' :\n' | xxd -r -p > "$1.scalar"
  [ "$(wc -c < "$1.scalar")" -eq 32 ] || { echo "bad scalar for $1"; exit 1; }
}
ca_ext="basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash"
leaf_ext() { printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=%s\n' "$1"; }

root() { # name cn
  key "$1"
  openssl req -new -x509 -key "$T/$1.key" -subj "/CN=$2" -days $DAYS \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -outform DER -out "$1.der"
}
signed() { # name cn issuer extfile-content
  key "$1"
  openssl req -new -key "$T/$1.key" -subj "/CN=$2" -out "$T/$1.csr"
  printf '%s\n' "$4" > "$T/$1.ext"
  openssl x509 -req -in "$T/$1.csr" -CA "$T/$3.pem" -CAkey "$T/$3.key" -CAcreateserial \
    -days $DAYS -extfile "$T/$1.ext" -outform DER -out "$1.der" 2>/dev/null
}
pem() { openssl x509 -inform DER -in "$1.der" -out "$T/$1.pem"; }

root root "zquic test root CA";                       pem root
signed inter "zquic test intermediate CA" root "$ca_ext"; pem inter
signed leaf localhost inter "$(leaf_ext 'DNS:localhost,IP:127.0.0.1,IP:::1')"; pem leaf; scalar leaf
root other_root "zquic untrusted root CA";             pem other_root
signed other_leaf localhost other_root "$(leaf_ext 'DNS:localhost,IP:127.0.0.1')"; scalar other_leaf
signed forged victim.example leaf "$(leaf_ext 'DNS:victim.example')"; scalar forged
rm -f ./*.srl
ls -l
