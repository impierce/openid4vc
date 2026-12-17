#!/bin/sh
# Generates the certificates and keys of the X.509 Request Object tests (`siopv2/tests/x509_request_objects.rs`)
# with OpenSSL 3 (`openssl ca`, which takes explicit validity dates). Run from anywhere; it writes into this directory.
# Every run makes new keys, so the tests read the files rather than hard-coding hashes or keys.
#
#   root                      P-256 root CA, valid 2025 to 2125: the trust anchor of the tests
#   other-root                P-256 root CA nobody issued the leaves under: a chain that is not anchored
#   intermediate              P-256 CA under root, pathlen 0
#   constrained-intermediate  P-256 CA under root, name constraints permitting DNS names under `allowed.example`
#   leaf                      P-256, under intermediate, SAN dNSName `verifier.example` and `alt.example`
#   leaf-direct               P-256, under root, SAN dNSName `verifier.example`
#   leaf-client-example-org   P-256, under intermediate, SAN dNSName `client.example.org`, the Verifier of the examples
#                             of OpenID4VP 1.0
#   leaf-ed25519              Ed25519, under intermediate, SAN dNSName `verifier.example`
#   leaf-expired              as leaf, valid 2020 to 2021
#   leaf-not-yet-valid        as leaf, valid 2120 to 2124
#   leaf-wildcard             SAN dNSName `*.example.com`
#   leaf-uppercase            SAN dNSName `Verifier.Example`
#   leaf-trailing-dot         SAN dNSName `verifier.example.`
#   leaf-ip                   SAN iPAddress `192.0.2.1`, no dNSName
#   leaf-uri                  SAN uniformResourceIdentifier `https://verifier.example`, no dNSName
#   leaf-cn-only              no SAN, subject CN `verifier.example`
#   leaf-ca                   basicConstraints cA, SAN dNSName `verifier.example`: a CA used as a leaf
#   leaf-self-signed          self-signed, SAN dNSName `verifier.example`
#   leaf-inside-constraints   under constrained-intermediate, SAN dNSName `api.allowed.example`
#   leaf-outside-constraints  under constrained-intermediate, SAN dNSName `verifier.example`
#
# Only the certificates (`<name>.pem`) and the private keys of the leaves (`<name>.key`, PKCS #8) are kept.
set -eu
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/new"
: > "$work/index.txt"
echo 1000 > "$work/serial"

cat > "$work/openssl.cnf" <<CNF
[ca]
default_ca = test_ca
[test_ca]
database = $work/index.txt
new_certs_dir = $work/new
serial = $work/serial
default_md = sha256
policy = any
unique_subject = no
copy_extensions = none
[any]
commonName = supplied
[req]
distinguished_name = dn
prompt = no
[dn]
CN = unused
[root]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[intermediate]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[constrained]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
nameConstraints = critical, permitted;DNS:allowed.example
[leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = \${ENV::SAN}
[leaf_without_san]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[ca_leaf]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = \${ENV::SAN}
CNF

# key <name> [ed25519]
key() {
  if [ "${2:-}" = ed25519 ]; then
    openssl genpkey -algorithm ed25519 -out "$work/$1.key"
  else
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/$1.key"
  fi
}

# issue <name> <issuer|-selfsign> <extensions> <start> <end> <common name>
issue() {
  openssl req -new -config "$work/openssl.cnf" -key "$work/$1.key" -subj "/CN=$6" -out "$work/$1.csr"
  if [ "$2" = -selfsign ]; then
    signer="-selfsign -keyfile $work/$1.key"
  else
    signer="-cert $work/$2.pem -keyfile $work/$2.key"
  fi
  # shellcheck disable=SC2086
  openssl ca -batch -notext -config "$work/openssl.cnf" $signer -extensions "$3" \
    -startdate "$4" -enddate "$5" -in "$work/$1.csr" -out "$work/$1.pem" 2> /dev/null
}

from=20250101000000Z
until=21250101000000Z
export SAN=DNS:unused

key root && issue root -selfsign root $from $until "Test Root CA"
key other-root && issue other-root -selfsign root $from $until "Other Root CA"
key intermediate && issue intermediate root intermediate $from $until "Test Intermediate CA"
key constrained-intermediate && issue constrained-intermediate root constrained $from $until "Constrained Intermediate CA"

# leaf <name> <issuer> <extensions> <subject alternative names> [start end] [ed25519]
leaf() {
  key "$1" "${7:-}"
  SAN=$4 issue "$1" "$2" "$3" "${5:-$from}" "${6:-21240101000000Z}" "$1"
}

leaf leaf intermediate leaf "DNS:verifier.example, DNS:alt.example"
leaf leaf-direct root leaf "DNS:verifier.example"
leaf leaf-client-example-org intermediate leaf "DNS:client.example.org"
leaf leaf-ed25519 intermediate leaf "DNS:verifier.example" $from 21240101000000Z ed25519
leaf leaf-expired intermediate leaf "DNS:verifier.example" 20200101000000Z 20210101000000Z
leaf leaf-not-yet-valid intermediate leaf "DNS:verifier.example" 21200101000000Z 21240101000000Z
leaf leaf-wildcard intermediate leaf "DNS:*.example.com"
leaf leaf-uppercase intermediate leaf "DNS:Verifier.Example"
leaf leaf-trailing-dot intermediate leaf "DNS:verifier.example."
leaf leaf-ip intermediate leaf "IP:192.0.2.1"
leaf leaf-uri intermediate leaf "URI:https://verifier.example"
key leaf-cn-only && issue leaf-cn-only intermediate leaf_without_san $from 21240101000000Z verifier.example
leaf leaf-ca intermediate ca_leaf "DNS:verifier.example"
leaf leaf-self-signed -selfsign leaf "DNS:verifier.example"
leaf leaf-inside-constraints constrained-intermediate leaf "DNS:api.allowed.example"
leaf leaf-outside-constraints constrained-intermediate leaf "DNS:verifier.example"

rm -f ./*.pem ./*.key
for name in root other-root intermediate constrained-intermediate; do
  cp "$work/$name.pem" .
done
for name in leaf leaf-direct leaf-client-example-org leaf-ed25519 leaf-expired leaf-not-yet-valid leaf-wildcard leaf-uppercase \
  leaf-trailing-dot leaf-ip leaf-uri leaf-cn-only leaf-ca leaf-self-signed leaf-inside-constraints \
  leaf-outside-constraints; do
  cp "$work/$name.pem" "$work/$name.key" .
done
