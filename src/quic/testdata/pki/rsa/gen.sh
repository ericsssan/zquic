#!/usr/bin/env bash
# Regenerate the RSA test PKI used by the chain-constraint tests in
# cert_verify.zig. Every key is RSA-2048, every signature sha256WithRSA.
# Validity is ~100 years from generation time. No private keys are kept: the
# tests only verify chains.
#
# Trust anchors: root.der, and root_pl0.der (pathLenConstraint 0).
#
#   inter.der            CA, signed by root
#   leaf.der             localhost, EKU serverAuth, signed by inter
#   leaf_noeku.der       localhost, no EKU                   (accepted)
#   leaf_anyeku.der      localhost, EKU anyExtendedKeyUsage  (accepted)
#   leaf_clientauth.der  localhost, EKU clientAuth only      (rejected)
#
# Each <x>.der below is an issuer signed by root, and leaf_<x>.der a localhost
# serverAuth leaf it signed:
#   noca        basicConstraints cA=FALSE                    (rejected)
#   nobc        no basicConstraints                          (rejected)
#   nokcs       keyUsage without keyCertSign                 (rejected)
#   ekuemail    CA restricted to EKU emailProtection         (rejected)
#   ekuserver   CA restricted to EKU serverAuth              (accepted)
#
# pathLenConstraint:
#   pl0.der -> pl0_sub.der -> leaf_pl0_sub.der   pl0 has pathlen 0, so its
#                                                 sub-CA may not issue   (rejected)
#   pl1.der -> pl1_sub.der -> leaf_pl1_sub.der   pathlen 1               (accepted)
#   pl0.der -> pl0_rollover.der -> leaf_pl0_rollover.der
#                                                 pl0_rollover is self-issued
#                                                 (pl0's name, new key), so it
#                                                 does not count             (accepted)
#   root_pl0.der -> r0_inter.der -> leaf_r0_inter.der
#                                                 anchor's pathlen 0     (rejected)
#   root_pl0.der -> leaf_r0.der                                          (accepted)
#
# Not processed, so rejected (fail closed):
#   nc.der -> leaf_nc.der           nc has nameConstraints permitted;DNS:corp.example
#                                   and issued a localhost leaf               (rejected)
#   leaf_crit.der                   localhost leaf from inter with an unknown
#                                   critical extension                         (rejected)
#   root_ekuemail.der -> leaf_root_ekuemail.der
#                                   anchor restricted to EKU emailProtection   (rejected)
#   nc_noncrit.der -> leaf_nc_noncrit.der
#                                   as nc, but nameConstraints not critical    (rejected)
#   root_nc.der -> leaf_root_nc.der anchor with critical nameConstraints       (rejected)
#   root_nc_noncrit.der -> leaf_root_nc_noncrit.der
#                                   anchor with non-critical nameConstraints   (rejected)
#   root_crit.der -> leaf_root_crit.der
#                                   anchor with an unknown critical extension  (rejected)
set -euo pipefail
cd "$(dirname "$0")"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
DAYS=36500

key() { openssl genrsa -out "$T/$1.key" 2048 2>/dev/null; }
pem() { openssl x509 -inform DER -in "$1.der" -out "$T/$1.pem"; }

root() { # name cn extra-basic-constraints [extra-extension]
  key "$1"
  openssl req -new -x509 -key "$T/$1.key" -subj "/CN=$2" -days $DAYS -sha256 \
    -addext "basicConstraints=critical,CA:TRUE$3" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    ${4:+-addext "$4"} -outform DER -out "$1.der"
  pem "$1"
}
signed() { # name cn issuer extfile-content
  key "$1"
  openssl req -new -key "$T/$1.key" -subj "/CN=$2" -out "$T/$1.csr"
  printf '%s\n' "$4" > "$T/$1.ext"
  openssl x509 -req -in "$T/$1.csr" -CA "$T/$3.pem" -CAkey "$T/$3.key" -CAcreateserial \
    -days $DAYS -sha256 -extfile "$T/$1.ext" -outform DER -out "$1.der" 2>/dev/null
  pem "$1"
}
ca() { printf 'basicConstraints=critical,CA:TRUE%s\nkeyUsage=critical,keyCertSign,cRLSign\n%s\n' "$1" "$2"; }
leaf_ext() { # eku-line
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n%s\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n' "$1"; }
server_leaf() { signed "$1" localhost "$2" "$(leaf_ext extendedKeyUsage=serverAuth)"; }

root root "zquic RSA test root CA" ""
root root_pl0 "zquic RSA test root CA pathlen 0" ",pathlen:0"

signed inter "zquic RSA test intermediate CA" root "$(ca '' '')"
server_leaf leaf inter
signed leaf_noeku localhost inter "$(leaf_ext '')"
signed leaf_anyeku localhost inter "$(leaf_ext extendedKeyUsage=anyExtendedKeyUsage)"
signed leaf_clientauth localhost inter "$(leaf_ext extendedKeyUsage=clientAuth)"

signed noca "zquic RSA test non-CA issuer" root "basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyCertSign"
signed nobc "zquic RSA test issuer without basicConstraints" root "keyUsage=critical,keyCertSign,cRLSign"
signed nokcs "zquic RSA test CA without keyCertSign" root "basicConstraints=critical,CA:TRUE
keyUsage=critical,digitalSignature,cRLSign"
signed ekuemail "zquic RSA test email-only CA" root "$(ca '' extendedKeyUsage=emailProtection)"
signed ekuserver "zquic RSA test serverAuth CA" root "$(ca '' extendedKeyUsage=serverAuth)"
for x in noca nobc nokcs ekuemail ekuserver; do server_leaf "leaf_$x" "$x"; done

signed pl0 "zquic RSA test CA pathlen 0" root "$(ca ,pathlen:0 '')"
signed pl0_sub "zquic RSA test sub-CA under pathlen 0" pl0 "$(ca '' '')"
server_leaf leaf_pl0_sub pl0_sub
signed pl0_rollover "zquic RSA test CA pathlen 0" pl0 "$(ca '' '')"
server_leaf leaf_pl0_rollover pl0_rollover
signed pl1 "zquic RSA test CA pathlen 1" root "$(ca ,pathlen:1 '')"
signed pl1_sub "zquic RSA test sub-CA under pathlen 1" pl1 "$(ca '' '')"
server_leaf leaf_pl1_sub pl1_sub

signed r0_inter "zquic RSA test CA under pathlen-0 root" root_pl0 "$(ca '' '')"
server_leaf leaf_r0_inter r0_inter
server_leaf leaf_r0 root_pl0

signed nc "zquic RSA test name-constrained CA" root "$(ca '' 'nameConstraints=critical,permitted;DNS:corp.example')"
server_leaf leaf_nc nc
signed leaf_crit localhost inter "$(leaf_ext extendedKeyUsage=serverAuth)
1.3.6.1.4.1.99999.1=critical,ASN1:NULL"
key root_ekuemail
openssl req -new -x509 -key "$T/root_ekuemail.key" -subj "/CN=zquic RSA test e-mail-only root CA" -days $DAYS -sha256 \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "extendedKeyUsage=emailProtection" -outform DER -out root_ekuemail.der
pem root_ekuemail
server_leaf leaf_root_ekuemail root_ekuemail

signed nc_noncrit "zquic RSA test non-critical name-constrained CA" root "$(ca '' 'nameConstraints=permitted;DNS:corp.example')"
server_leaf leaf_nc_noncrit nc_noncrit
root root_nc "zquic RSA test name-constrained root CA" "" "nameConstraints=critical,permitted;DNS:corp.example"
server_leaf leaf_root_nc root_nc
root root_nc_noncrit "zquic RSA test non-critical name-constrained root CA" "" "nameConstraints=permitted;DNS:corp.example"
server_leaf leaf_root_nc_noncrit root_nc_noncrit
root root_crit "zquic RSA test root CA with an unknown critical extension" "" "1.3.6.1.4.1.99999.1=critical,ASN1:NULL"
server_leaf leaf_root_crit root_crit

rm -f ./*.srl
ls -l
