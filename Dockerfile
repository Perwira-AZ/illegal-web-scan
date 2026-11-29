FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml README.md alembic.ini ./
COPY radar ./radar
COPY alembic ./alembic
COPY seeds ./seeds

RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir . && \
    useradd -m -u 1000 radar && \
    mkdir -p /app/data/evidence && chown -R radar:radar /app/data

USER radar
EXPOSE 8080
CMD ["radar", "web", "--host", "0.0.0.0", "--port", "8080"]
