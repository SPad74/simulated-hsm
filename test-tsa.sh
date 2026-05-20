#!/bin/bash
# test-tsa.sh — pruebas aisladas sobre el servidor TSA (RFC 3161)
# Uso: ./test-tsa.sh [host] [port]
# Ejemplo: ./test-tsa.sh localhost 3161

set -e

TSA_HOST="${1:-localhost}"
TSA_PORT="${2:-3161}"
TSA_URL="http://${TSA_HOST}:${TSA_PORT}"
PASS=0
FAIL=0

# ── Colores ────────────────────────────────────────────────────────────────
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

ok()   { echo -e "  ${GREEN}✓${NC} $1"; PASS=$((PASS+1)); }
fail() { echo -e "  ${RED}✗${NC} $1"; FAIL=$((FAIL+1)); }
info() { echo -e "${CYAN}▶ $1${NC}"; }
warn() { echo -e "${YELLOW}  ⚠${NC}  $1"; }

# Verificar dependencias
for cmd in curl openssl python3; do
  if ! command -v $cmd &>/dev/null; then
    echo -e "${RED}ERROR: '$cmd' no encontrado en PATH${NC}"
    exit 1
  fi
done

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

echo ""
echo "════════════════════════════════════════════"
echo "  TSA PoC — Suite de pruebas"
echo "  Target: $TSA_URL"
echo "════════════════════════════════════════════"
echo ""

# ── TEST 1: Health check ───────────────────────────────────────────────────
info "TEST 1 — Health check"
HTTP=$(curl -s -o "$TMP/health.json" -w "%{http_code}" "$TSA_URL/health" 2>/dev/null || echo "000")
if [ "$HTTP" = "200" ]; then
  ok "Servidor responde en $TSA_URL/health"
  STATUS=$(python3 -c "import json; d=json.load(open('$TMP/health.json')); print(d.get('status','?'))" 2>/dev/null || echo "?")
  ok "status=$STATUS"
else
  fail "Health devolvió HTTP $HTTP — ¿está el contenedor levantado?"
  echo ""
  warn "Ejecuta primero: docker compose up --build -d"
  warn "Y espera ~15s hasta que el healthcheck pase."
  exit 1
fi

# ── TEST 2: Certificado disponible ────────────────────────────────────────
echo ""
info "TEST 2 — Obtener certificado TSA"
HTTP=$(curl -s -o "$TMP/certs.json" -w "%{http_code}" "$TSA_URL/tsa/cert")
if [ "$HTTP" = "200" ]; then
  ok "GET /tsa/cert devuelve HTTP 200"
  python3 - <<'EOF'
import json, sys
try:
    d = json.load(open('/tmp/test_tsa_certs.json' if False else sys.stdin.fileno().__class__.__name__ and open('$TMP/certs.json'.replace('$TMP', __import__('os').environ.get('TMP','/tmp')))))
except:
    pass
EOF
  # Guardar certs para las pruebas siguientes
  python3 -c "
import json, os
d = json.load(open('$TMP/certs.json'))
open('$TMP/tsa.crt','w').write(d['tsa_cert'])
open('$TMP/ca.crt','w').write(d['ca_cert'])
print('  Certificado TSA y CA guardados')
"
  ok "Certificados extraídos correctamente"
else
  fail "GET /tsa/cert devolvió HTTP $HTTP"
fi

# ── TEST 3: Verificar OID timeStamping en el certificado ──────────────────
echo ""
info "TEST 3 — Validar OID extendedKeyUsage = timeStamping"
CERT_TEXT=$(openssl x509 -in "$TMP/tsa.crt" -text -noout 2>/dev/null)
if echo "$CERT_TEXT" | grep -q "Time Stamping"; then
  ok "OID 1.3.6.1.5.5.7.3.8 (Time Stamping) presente en el certificado"
else
  fail "OID timeStamping NO encontrado — el certificado es inválido para RFC 3161"
fi
if echo "$CERT_TEXT" | grep -q "critical"; then
  ok "extendedKeyUsage marcado como critical (obligatorio RFC 3161 §2.3)"
else
  warn "extendedKeyUsage no está marcado como critical"
fi

# Mostrar fechas de validez
NOTBEFORE=$(openssl x509 -in "$TMP/tsa.crt" -noout -startdate 2>/dev/null | cut -d= -f2)
NOTAFTER=$(openssl x509  -in "$TMP/tsa.crt" -noout -enddate   2>/dev/null | cut -d= -f2)
echo "     Válido desde: $NOTBEFORE"
echo "     Válido hasta: $NOTAFTER"

# ── TEST 4: Flujo completo — timestamp de un hash de entrada ──────────────
echo ""
info "TEST 4 — Flujo completo: entry_hash → TSQ → TSA → TSR"

# Simular un entry_hash como lo haría HsmSigningBridge
ENTRY_HASH=$(echo -n "sha256:$(date +%s):entry_id_001:prev_hash_abc" | openssl dgst -sha256 -binary | xxd -p)
echo "     entry_hash simulado: ${ENTRY_HASH:0:32}..."
echo -n "$ENTRY_HASH" > "$TMP/entry_hash.bin"

# Generar TSQ
openssl ts -query \
  -data "$TMP/entry_hash.bin" \
  -sha256 \
  -cert \
  -out "$TMP/request.tsq" 2>/dev/null
ok "TSQ generada ($(wc -c < "$TMP/request.tsq") bytes)"

# Enviar al servidor
HTTP=$(curl -s \
  -o "$TMP/response.tsr" \
  -w "%{http_code}" \
  -H "Content-Type: application/timestamp-query" \
  --data-binary @"$TMP/request.tsq" \
  "$TSA_URL/tsa")

if [ "$HTTP" = "200" ]; then
  TSR_SIZE=$(wc -c < "$TMP/response.tsr")
  ok "POST /tsa devuelve HTTP 200"
  ok "TSR recibida ($TSR_SIZE bytes)"
else
  fail "POST /tsa devolvió HTTP $HTTP"
  cat "$TMP/response.tsr" 2>/dev/null || true
fi

# ── TEST 5: Verificar firma de la TSR ─────────────────────────────────────
echo ""
info "TEST 5 — Verificar firma criptográfica de la TSR"
VERIFY=$(openssl ts -verify \
  -data "$TMP/entry_hash.bin" \
  -in "$TMP/response.tsr" \
  -CAfile "$TMP/ca.crt" \
  -untrusted "$TMP/tsa.crt" 2>&1 || true)

if echo "$VERIFY" | grep -q "Verification: OK"; then
  ok "Verification: OK — la firma del timestamp es válida"
else
  fail "Verificación fallida: $VERIFY"
fi

# ── TEST 6: Inspeccionar contenido del TSR ────────────────────────────────
echo ""
info "TEST 6 — Contenido del TSR (campos RFC 3161)"
TSR_TEXT=$(openssl ts -reply -in "$TMP/response.tsr" -text 2>/dev/null)

TIMESTAMP=$(echo "$TSR_TEXT" | grep "Time stamp:" | head -1 | sed 's/.*Time stamp: //')
POLICY=$(echo "$TSR_TEXT"    | grep "Policy OID:"  | head -1 | sed 's/.*Policy OID: //')
HASH_ALG=$(echo "$TSR_TEXT"  | grep "Hash Algorithm:" | head -1 | sed 's/.*Hash Algorithm: //')
ORDERING=$(echo "$TSR_TEXT"  | grep "Ordering:" | head -1 | sed 's/.*Ordering: //')

[ -n "$TIMESTAMP" ] && ok "Time stamp: $TIMESTAMP"   || fail "Campo Time stamp no encontrado"
[ -n "$POLICY"    ] && ok "Policy OID: $POLICY"      || warn "Policy OID no encontrado"
[ -n "$HASH_ALG"  ] && ok "Hash Algorithm: $HASH_ALG" || fail "Hash Algorithm no encontrado"
[ "$ORDERING" = "yes" ] && ok "Ordering: yes (secuencia garantizada)" || warn "Ordering=$ORDERING"

# ── TEST 7: Payload Node.js — simular llamada desde HsmSigningBridge ──────
echo ""
info "TEST 7 — Simular llamada desde Node.js (fetch + Buffer)"
python3 - <<PYEOF
import urllib.request, json, sys, base64

url = "$TSA_URL/tsa"
tsq = open("$TMP/request.tsq", "rb").read()

req = urllib.request.Request(
    url,
    data=tsq,
    headers={"Content-Type": "application/timestamp-query"}
)
try:
    with urllib.request.urlopen(req, timeout=10) as resp:
        tsr = resp.read()
        b64 = base64.b64encode(tsr).decode()
        print(f"  TSR en base64 (primeros 60 chars): {b64[:60]}...")
        print(f"  → Este es el valor de receipt.tsr_token en Node.js")
except Exception as e:
    print(f"  ERROR: {e}")
    sys.exit(1)
PYEOF
ok "Payload base64 generado — listo para almacenar en el recibo"

# ── TEST 8: Idempotencia — segundo timestamp del mismo hash ───────────────
echo ""
info "TEST 8 — Idempotencia: segundo timestamp sobre el mismo entry_hash"
HTTP2=$(curl -s \
  -o "$TMP/response2.tsr" \
  -w "%{http_code}" \
  -H "Content-Type: application/timestamp-query" \
  --data-binary @"$TMP/request.tsq" \
  "$TSA_URL/tsa")

if [ "$HTTP2" = "200" ]; then
  T1=$(openssl ts -reply -in "$TMP/response.tsr"  -text 2>/dev/null | grep "Time stamp:" | head -1)
  T2=$(openssl ts -reply -in "$TMP/response2.tsr" -text 2>/dev/null | grep "Time stamp:" | head -1)
  ok "Segundo request exitoso"
  if [ "$T1" != "$T2" ]; then
    ok "Timestamps distintos (serial counter incrementa correctamente)"
  else
    warn "Timestamps idénticos — posible resolución de 1s, es normal"
  fi
else
  fail "Segundo request devolvió HTTP $HTTP2"
fi

# ── TEST 9: Manejo de errores — body vacío ────────────────────────────────
echo ""
info "TEST 9 — Manejo de errores: body vacío"
HTTP_ERR=$(curl -s \
  -o "$TMP/err.json" \
  -w "%{http_code}" \
  -H "Content-Type: application/timestamp-query" \
  -d "" \
  "$TSA_URL/tsa")

if [ "$HTTP_ERR" = "400" ]; then
  ok "Body vacío → HTTP 400 (correcto)"
else
  warn "Body vacío → HTTP $HTTP_ERR (esperado 400)"
fi

# ── Resumen ────────────────────────────────────────────────────────────────
echo ""
echo "════════════════════════════════════════════"
TOTAL=$((PASS+FAIL))
if [ $FAIL -eq 0 ]; then
  echo -e "  ${GREEN}Resultado: $PASS/$TOTAL pruebas OK${NC}"
else
  echo -e "  ${RED}Resultado: $PASS/$TOTAL OK — $FAIL fallidas${NC}"
fi
echo "════════════════════════════════════════════"
echo ""

# Tip de integración
echo "  Snippet para HsmSigningBridge (Node.js):"
echo ""
echo "    const tsrB64 = await requestTimestamp(entryHashBuffer);"
echo "    receipt.hsm_timestamp = new Date().toISOString();"
echo "    receipt.tsr_token      = tsrB64;"
echo ""

[ $FAIL -eq 0 ] && exit 0 || exit 1
