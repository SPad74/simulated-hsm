FROM python:3.12-slim

# openssl incluido en debian slim, pero verificamos versión >= 3.x
RUN apt-get update && apt-get install -y --no-install-recommends \
    openssl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /tsa

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY setup.sh .
COPY server.py .

RUN chmod +x setup.sh

# Volumen para persistir claves generadas en setup.sh
VOLUME ["/tsa/keys"]

ENV TSA_KEYS_DIR=/tsa/keys
ENV PORT=3161

EXPOSE 3161

# Entrypoint: genera claves si no existen, luego arranca el servidor
CMD ["sh", "-c", "/tsa/setup.sh && python server.py"]
