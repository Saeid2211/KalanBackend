FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && rm -rf /var/lib/apt/lists/*
# Put the official sing-box binary (same major version as the app's libbox, 1.13.x) next to this Dockerfile:
COPY sing-box /usr/local/bin/sing-box
RUN chmod +x /usr/local/bin/sing-box
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY kalan ./kalan
VOLUME ["/app/data", "/app/public"]
EXPOSE 8787
CMD ["python", "-m", "kalan", "run", "--config", "/app/config.json"]
