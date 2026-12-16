FROM python:3.13-slim

WORKDIR /app
ENV PORT=8080 DATA_DIR=/data PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

COPY domain.py ecosystems.py planning.py routes.py server.py storage.py validation.py dashboard.html ./

RUN mkdir -p /data /run/exposure \
    && chown 10001:10001 /data \
    && python -c "from pathlib import Path; from secrets import token_bytes; Path('/run/exposure/snapshot.key').write_bytes(token_bytes(32))" \
    && chown 10001:10001 /run/exposure/snapshot.key \
    && chmod 0400 /run/exposure/snapshot.key

USER 10001:10001
EXPOSE 8080
CMD ["python", "server.py"]
