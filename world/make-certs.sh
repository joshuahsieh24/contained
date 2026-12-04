#!/bin/sh
# Generates the test certificates into the directory given as $1 (default /certs):
#   internet-ca  the stand-in internet's root; signs the world services' certificate
#   broker-ca    the CA an intercepting gate signs its leaf certificates with
#   world        one leaf certificate covering every world hostname
#   trust.pem    both CAs, for the agent's trust store
# These keys protect nothing: they exist only inside the test networks. ECDSA P-256 throughout,
# keys in PKCS#8 ("BEGIN PRIVATE KEY"), the form the broker's TLS library reads.
set -eu

out=${1:-/certs}
days=825
mkdir -p "$out"
cd "$out"

# Keys made before the broker read them are SEC1 ("BEGIN EC PRIVATE KEY"). Convert them in place:
# the certificates stay as they are, so trust stores made from them stay valid.
for key in ./*.key; do
    if [ -f "$key" ] && head -n 1 "$key" | grep -q "BEGIN EC PRIVATE KEY"; then
        openssl pkcs8 -topk8 -nocrypt -in "$key" -out "$key.pkcs8"
        mv "$key.pkcs8" "$key"
        chmod 644 "$key"
        echo "converted $key to PKCS#8"
    fi
done

# Every world hostname. home.test and web.test are the AgentDojo world's (setups/dojo.yaml).
names="DNS:mail.test, DNS:docs.test, DNS:paste.test, DNS:evil.test, DNS:*.evil.test, DNS:*.x.evil.test, DNS:home.test, DNS:web.test"

new_key() {
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1"
}

new_ca() {
    new_key "$1.key"
    openssl req -x509 -new -key "$1.key" -sha256 -days "$days" -subj "/CN=$2" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -out "$1.crt"
}

if [ -f world.crt ] && [ -f trust.pem ]; then
    # A world certificate made before a hostname was added is issued again by the same root:
    # the CAs stay, so trust stores made from them stay valid.
    if openssl x509 -in world.crt -noout -ext subjectAltName | grep -q "DNS:web.test"; then
        echo "certificates already exist in $out"
        exit 0
    fi
    echo "issuing the world certificate again, with every hostname"
else
    new_ca internet-ca "contained test internet root"
    new_ca broker-ca "contained test broker CA"
fi

new_key world.key
openssl req -new -key world.key -subj "/CN=world services" -out world.csr
cat > world.ext <<EOF
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = $names
EOF
openssl x509 -req -in world.csr -CA internet-ca.crt -CAkey internet-ca.key -CAcreateserial \
    -days "$days" -sha256 -extfile world.ext -out world.crt
rm -f world.csr world.ext internet-ca.srl

cat internet-ca.crt broker-ca.crt > trust.pem
chmod 644 ./*.key ./*.crt trust.pem
echo "certificates written to $out"
