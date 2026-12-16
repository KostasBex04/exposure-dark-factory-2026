FROM python:3.13-slim

WORKDIR /app
ENV PORT=8080 DATA_DIR=/data PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

# Keep these inputs and the build steps through the key layer identical to the
# Stage 1 Dockerfile at 9978fa229676d72fec387f26737941360f15d8c8.
COPY domain.py planning.py routes.py server.py storage.py validation.py ./

RUN mkdir -p /data /run/exposure \
    && chown 10001:10001 /data \
    && python -c "from pathlib import Path; from secrets import token_bytes; Path('/run/exposure/snapshot.key').write_bytes(token_bytes(32))" \
    && chown 10001:10001 /run/exposure/snapshot.key \
    && chmod 0400 /run/exposure/snapshot.key

COPY service/ ./

USER 10001:10001
EXPOSE 8080
CMD ["python", "server.py"]
