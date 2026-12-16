FROM python:3.13-slim

WORKDIR /app
ENV PORT=8080 DATA_DIR=/data PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

RUN mkdir -p /data && chown 10001:10001 /data
COPY domain.py planning.py routes.py server.py storage.py validation.py ./

USER 10001:10001
EXPOSE 8080
CMD ["python", "server.py"]
