# TSA PoC — RFC 3161 Timestamp Authority

Servicio de sellado de tiempo que simula el rol del HSM en `C-48 HsmSigningBridge`.  
Implementa RFC 3161 usando `openssl ts` como motor criptográfico.

## Levantar

```bash
docker compose up --build
```

Primera vez: `setup.sh` genera la clave RSA-2048 y el certificado con  
`extendedKeyUsage=critical,timeStamping` (OID 1.3.6.1.5.5.7.3.8).  
Los reinicios son idempotentes — las claves persisten en el volumen `tsa-keys`.

## Endpoints

| Método | Ruta        | Descripción                                  |
|--------|-------------|----------------------------------------------|
| GET    | `/health`   | Estado del servicio y verificación de claves |
| POST   | `/tsa`      | Recibe TSQ (DER), devuelve TSR (DER)         |
| GET    | `/tsa/cert` | Certificado TSA + CA en PEM (JSON)           |

---

## Probar con curl

### 1. Health check
```bash
curl http://localhost:3161/health
```

### 2. Generar TSQ y pedir timestamp
```bash
# Crear archivo de prueba
echo "entry_hash_de_prueba_abc123" > /tmp/data.txt

# Generar TSQ (TimeStampRequest)
openssl ts -query \
  -data /tmp/data.txt \
  -sha256 \
  -cert \
  -out /tmp/request.tsq

# Enviar al servidor TSA
curl -s \
  -H "Content-Type: application/timestamp-query" \
  --data-binary @/tmp/request.tsq \
  http://localhost:3161/tsa \
  -o /tmp/response.tsr

echo "TSR recibida: $(wc -c < /tmp/response.tsr) bytes"
```

### 3. Verificar la TSR
```bash
# Descargar certificado CA del servidor
curl -s http://localhost:3161/tsa/cert | python3 -c "
import json,sys
d = json.load(sys.stdin)
open('/tmp/tsa.crt','w').write(d['tsa_cert'])
open('/tmp/ca.crt','w').write(d['ca_cert'])
print('Certificados guardados')
"

# Verificar firma del timestamp
openssl ts -verify \
  -data /tmp/data.txt \
  -in /tmp/response.tsr \
  -CAfile /tmp/ca.crt \
  -untrusted /tmp/tsa.crt
```

Salida esperada: `Verification: OK`

### 4. Inspeccionar contenido del TSR
```bash
openssl ts -reply -in /tmp/response.tsr -text
```

---

## Cliente Node.js (para HsmSigningBridge)

```javascript
// tsaClient.js — llamada RFC 3161 desde tu audit-service Node.js
const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const os = require('os');

const TSA_URL = process.env.TSA_URL || 'http://localhost:3161/tsa';

/**
 * Solicita un timestamp RFC 3161 para un hash dado.
 * @param {Buffer} dataBuffer - El entry_hash a sellar
 * @returns {{ tsrBuffer: Buffer, timestamp: string }}
 */
async function requestTimestamp(dataBuffer) {
  const tmpDir = os.tmpdir();
  const dataPath = path.join(tmpDir, `tsa_data_${Date.now()}.bin`);
  const tsqPath  = path.join(tmpDir, `tsa_req_${Date.now()}.tsq`);
  const tsrPath  = path.join(tmpDir, `tsa_res_${Date.now()}.tsr`);

  try {
    // 1. Escribir datos a sellar
    fs.writeFileSync(dataPath, dataBuffer);

    // 2. Generar TSQ con openssl
    execSync(
      `openssl ts -query -data ${dataPath} -sha256 -cert -out ${tsqPath}`,
      { stdio: 'pipe' }
    );

    // 3. Enviar TSQ al servidor TSA
    const tsqBuffer = fs.readFileSync(tsqPath);
    const response = await fetch(TSA_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/timestamp-query' },
      body: tsqBuffer,
    });

    if (!response.ok) {
      const err = await response.text();
      throw new Error(`TSA error ${response.status}: ${err}`);
    }

    const tsrBuffer = Buffer.from(await response.arrayBuffer());
    fs.writeFileSync(tsrPath, tsrBuffer);

    // 4. Extraer timestamp del TSR
    const tsrText = execSync(
      `openssl ts -reply -in ${tsrPath} -text`,
      { stdio: 'pipe' }
    ).toString();

    const match = tsrText.match(/Time stamp:\s*(.+)/);
    const timestamp = match ? new Date(match[1]).toISOString() : new Date().toISOString();

    return { tsrBuffer, timestamp };

  } finally {
    [dataPath, tsqPath, tsrPath].forEach(p => {
      try { fs.unlinkSync(p); } catch (_) {}
    });
  }
}

// Uso en HsmSigningBridge:
// const { tsrBuffer, timestamp } = await requestTimestamp(entryHashBuffer);
// receipt.hsm_timestamp = timestamp;
// receipt.tsr_token      = tsrBuffer.toString('base64');

module.exports = { requestTimestamp };
```

> **Nota:** el cliente Node.js requiere `openssl` en el PATH del contenedor.  
> Añade `RUN apt-get install -y openssl` a tu Dockerfile de audit-service.

---

## Estructura del proyecto

```
tsa-poc/
├── docker-compose.yml
└── tsa/
    ├── Dockerfile
    ├── requirements.txt
    ├── setup.sh       # genera claves + cert con OID timeStamping
    └── server.py      # Flask: POST /tsa → openssl ts -reply
```

## Integración con tu docker-compose principal

Cuando tengas el stack completo (Fabric + PostgreSQL + audit-service), agrega:

```yaml
# En tu docker-compose principal
services:
  tsa:
    build: ./tsa
    ports:
      - "3161:3161"
    volumes:
      - tsa-keys:/tsa/keys

  audit-service:
    environment:
      TSA_URL: http://tsa:3161/tsa  # nombre del servicio Docker
```
