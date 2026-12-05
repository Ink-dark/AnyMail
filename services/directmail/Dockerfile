FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .

# Run unprivileged and bind loopback by default (P0-3). Set
# DM_BIND_HOST=0.0.0.0 only when a TLS/mTLS reverse proxy fronts the service.
RUN useradd --system --uid 10001 --no-create-home anymail
USER 10001
ENV DM_BIND_HOST=127.0.0.1
EXPOSE 8081

HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8081/healthz', timeout=2).status == 200 else 1)"

CMD ["sh", "-c", "exec uvicorn app:app --host \"${DM_BIND_HOST}\" --port \"${PORT:-8081}\""]
