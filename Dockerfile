# QuantumSeal LK – container image (Cloud Run ready: listens on $PORT, default 8080)
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PORT=8080

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .

# Run as a non-root user; data/ holds the local ML-DSA key and the registry.
RUN useradd --create-home --uid 10001 appuser \
    && mkdir -p data \
    && chown -R appuser:appuser /app/data
USER appuser

EXPOSE 8080
CMD ["sh", "-c", "streamlit run app.py --server.address=0.0.0.0 --server.port=${PORT} --server.headless=true"]
