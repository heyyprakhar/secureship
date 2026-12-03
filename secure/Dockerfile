FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0

WORKDIR /app

# Pull the fixed Debian libzstd1 (Trivy flagged the base-image version), then
# leave no apt lists in the final layer.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libzstd1 \
 && rm -rf /var/lib/apt/lists/*

# Install as root, with no pip cache left in the image.
COPY secure/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --upgrade pip setuptools wheel \
 && pip install --no-cache-dir -r /app/requirements.txt \
 && (pip uninstall -y setuptools wheel jaraco.context || true)

COPY secure/app.py /app/app.py

RUN useradd --create-home --uid 10001 appuser \
 && mkdir -p /app/uploads \
 && chown -R appuser:appuser /app

USER appuser

EXPOSE 5001

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5001/health', timeout=2)"

# JWT_SECRET is supplied at runtime; it is never baked into the image.
CMD ["python", "app.py"]
