FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=10000

WORKDIR /app

COPY watcher_service/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY watcher_service/ /app/watcher_service/
COPY backend/core/watcher.py /app/backend/core/watcher.py
RUN touch /app/backend/__init__.py /app/backend/core/__init__.py

EXPOSE 10000
CMD ["sh", "-c", "uvicorn watcher_service.main:app --host 0.0.0.0 --port ${PORT:-10000}"]
