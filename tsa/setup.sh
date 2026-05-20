#!/bin/bash
set -e

KEYS_DIR="/tsa/keys"
mkdir -p "$KEYS_DIR"

# ── Si ya existe el certificado, no regenerar ──────────────────────────────
if [ -f "$KEYS_DIR/tsa.crt" ]; then
  echo "[TSA] Certificado ya existe — omitiendo generación."
  exit 0
fi

echo "[TSA] Generando clave privada RSA-2048..."
openssl genrsa -out "$KEYS_DIR/tsa.key" 2048

echo "[TSA] Generando certificado CA autofirmado..."
openssl req -new -x509 \
  -key "$KEYS_DIR/tsa.key" \
  -out "$KEYS_DIR/ca.crt" \
  -days 3650 \
  -subj "/C=EC/O=SRI-PoC/CN=SRI-TSA-CA"

# ── CSR con extensión timeStamping (OID crítico exigido por RFC 3161) ──────
echo "[TSA] Generando CSR para certificado TSA..."
openssl req -new \
  -key "$KEYS_DIR/tsa.key" \
  -out "$KEYS_DIR/tsa.csr" \
  -subj "/C=EC/O=SRI-PoC/CN=SRI-TSA"

# Extensiones: extendedKeyUsage=timeStamping es el OID 1.3.6.1.5.5.7.3.8
# critical = obligatorio según RFC 3161 §2.3
cat > "$KEYS_DIR/tsa_ext.cnf" <<EOF
[tsa_ext]
basicConstraints        = CA:FALSE
keyUsage                = critical, digitalSignature
extendedKeyUsage        = critical, timeStamping
subjectKeyIdentifier    = hash
authorityKeyIdentifier  = keyid:always
EOF

echo "[TSA] Firmando certificado TSA con CA..."
openssl x509 -req \
  -in "$KEYS_DIR/tsa.csr" \
  -CA "$KEYS_DIR/ca.crt" \
  -CAkey "$KEYS_DIR/tsa.key" \
  -CAcreateserial \
  -out "$KEYS_DIR/tsa.crt" \
  -days 3650 \
  -extfile "$KEYS_DIR/tsa_ext.cnf" \
  -extensions tsa_ext

# ── Configuración openssl.cnf para openssl ts -reply ──────────────────────
cat > "$KEYS_DIR/openssl-tsa.cnf" <<EOF
[ tsa ]
default_tsa = tsa_config

[ tsa_config ]
dir                     = $KEYS_DIR
serial                  = \$dir/tsa.serial
crypto_device           = builtin
signer_cert             = \$dir/tsa.crt
certs                   = \$dir/ca.crt
signer_key              = \$dir/tsa.key
signer_digest           = sha256
default_policy          = 1.2.3.4.1
digests                 = sha256, sha384, sha512
accuracy                = secs:1, millisecs:500, microsecs:100
clock_precision_digits  = 0
ordering                = yes
tsa_name                = yes
ess_cert_id_chain       = yes
ess_cert_id_alg         = sha256
EOF

# Serial inicial para el contador de timestamps
echo "01" > "$KEYS_DIR/tsa.serial"

echo "[TSA] ✓ Setup completo. Archivos en $KEYS_DIR:"
ls -la "$KEYS_DIR"
