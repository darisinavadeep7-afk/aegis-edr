FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN groupadd --gid 10001 aegis && \
    useradd --uid 10001 --gid aegis --shell /bin/bash --create-home aegis

COPY requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt

COPY --chown=aegis:aegis . .
RUN mkdir -p /app/model_artifacts /app/generated_reports && \
    chown -R aegis:aegis /app/model_artifacts /app/generated_reports

USER aegis

EXPOSE 8000

CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
