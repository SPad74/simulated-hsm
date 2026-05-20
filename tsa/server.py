"""
TSA Server — RFC 3161
Simula el rol del HSM como autoridad de sellado de tiempo.

Flujo por request:
  1. Recibe TSQ (TimeStampRequest) en DER via POST /tsa
  2. Llama a `openssl ts -reply` con la config y claves generadas en setup.sh
  3. Devuelve TSR (TimeStampResponse) en DER

Content-Type de entrada:  application/timestamp-query  (RFC 3161 §3.4)
Content-Type de salida:   application/timestamp-reply   (RFC 3161 §3.5)
"""

import subprocess
import tempfile
import os
import logging
from flask import Flask, request, Response, jsonify

app = Flask(__name__)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [TSA] %(levelname)s %(message)s"
)
log = logging.getLogger(__name__)

KEYS_DIR = os.environ.get("TSA_KEYS_DIR", "/tsa/keys")
OPENSSL_CNF = os.path.join(KEYS_DIR, "openssl-tsa.cnf")


def _check_ready() -> bool:
    required = ["tsa.key", "tsa.crt", "ca.crt", "openssl-tsa.cnf", "tsa.serial"]
    return all(os.path.exists(os.path.join(KEYS_DIR, f)) for f in required)


@app.route("/health", methods=["GET"])
def health():
    ready = _check_ready()
    status = 200 if ready else 503
    return jsonify({"status": "ok" if ready else "not_ready", "keys_dir": KEYS_DIR}), status


@app.route("/tsa", methods=["POST"])
def timestamp():
    # ── Validación de Content-Type ─────────────────────────────────────────
    ct = request.content_type or ""
    if "timestamp-query" not in ct and "octet-stream" not in ct:
        log.warning("Content-Type inesperado: %s", ct)
        # Permisivo para facilitar pruebas con curl/Postman

    if not request.data:
        return jsonify({"error": "Body vacío — se esperaba TSQ en DER"}), 400

    if not _check_ready():
        return jsonify({"error": "TSA no inicializada — ejecuta setup.sh"}), 503

    tsq_bytes = request.data
    log.info("TSQ recibida: %d bytes", len(tsq_bytes))

    # ── Escribir TSQ a archivo temporal ────────────────────────────────────
    with tempfile.NamedTemporaryFile(suffix=".tsq", delete=False) as tsq_file:
        tsq_file.write(tsq_bytes)
        tsq_path = tsq_file.name

    tsr_path = tsq_path.replace(".tsq", ".tsr")

    try:
        # ── Llamada a openssl ts -reply ─────────────────────────────────────
        cmd = [
            "openssl", "ts", "-reply",
            "-config", OPENSSL_CNF,
            "-queryfile", tsq_path,
            "-out", tsr_path,
        ]

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=10
        )

        if result.returncode != 0:
            log.error("openssl ts -reply falló:\n%s", result.stderr)
            return jsonify({
                "error": "Error generando timestamp",
                "detail": result.stderr.strip()
            }), 500

        # ── Leer y devolver TSR ─────────────────────────────────────────────
        with open(tsr_path, "rb") as f:
            tsr_bytes = f.read()

        log.info("TSR generada: %d bytes", len(tsr_bytes))

        return Response(
            tsr_bytes,
            status=200,
            mimetype="application/timestamp-reply"
        )

    except subprocess.TimeoutExpired:
        log.error("openssl ts -reply timeout")
        return jsonify({"error": "Timeout generando timestamp"}), 504

    finally:
        # Limpieza de archivos temporales
        for path in [tsq_path, tsr_path]:
            if os.path.exists(path):
                os.unlink(path)


@app.route("/tsa/cert", methods=["GET"])
def get_cert():
    """Devuelve el certificado TSA en PEM — útil para que el cliente lo importe como trusted."""
    cert_path = os.path.join(KEYS_DIR, "tsa.crt")
    ca_path = os.path.join(KEYS_DIR, "ca.crt")
    if not os.path.exists(cert_path):
        return jsonify({"error": "Certificado no generado aún"}), 503
    with open(cert_path) as f:
        tsa_cert = f.read()
    with open(ca_path) as f:
        ca_cert = f.read()
    return jsonify({"tsa_cert": tsa_cert, "ca_cert": ca_cert})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 3161))
    log.info("Iniciando TSA server en puerto %d", port)
    log.info("Keys dir: %s", KEYS_DIR)
    app.run(host="0.0.0.0", port=port)
