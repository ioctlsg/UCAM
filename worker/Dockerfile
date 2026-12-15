FROM python:3.12-slim

# nmap lives here: the scanner tier
RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /srv

RUN pip install --no-cache-dir --upgrade pip

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

# Runs as root so nmap can use raw sockets (ping sweep); falls back to
# TCP-connect discovery automatically when raw sockets are unavailable.
CMD ["celery", "-A", "app.celery_app", "worker", "-l", "info", "-c", "1"]
