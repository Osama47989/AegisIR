FROM python:3.12-slim

LABEL maintainer="Osama Ramay"
LABEL description="AegisIR Incident Response and Digital Forensics"
LABEL version="1.0.0"

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PIP_NO_CACHE_DIR=1
ENV DEBIAN_FRONTEND=noninteractive

WORKDIR /app

RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --system aegisir \
    && useradd --system --gid aegisir --create-home aegisir

COPY requirements.txt .

RUN python -m pip install --no-cache-dir -r requirements.txt

COPY aegisir/ ./aegisir/
COPY dashboard/ ./dashboard/
COPY samples/ ./samples/

RUN mkdir -p reports evidence_store \
    && chown aegisir:aegisir reports evidence_store

USER aegisir

EXPOSE 8501

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8501/_stcore/health', timeout=3)"

CMD ["python", "-m", "streamlit", "run", "dashboard/app.py", "--server.address=0.0.0.0", "--server.port=8501", "--server.headless=true", "--browser.gatherUsageStats=false"]
