# The forwarder's whole world: Python, a PostgreSQL client, one crypto library.
# No container runtime, no shell access to the host, nothing of the workstation's home.
FROM docker.io/library/python:3.12-alpine
RUN apk add --no-cache postgresql16-client && pip install --no-cache-dir "cryptography>=42"
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
CMD ["python3", "/app/pushwatch.py"]
