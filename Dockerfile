
FROM python:3.12-slim

WORKDIR /app

LABEL org.opencontainers.image.source="https://github.com/akashgtub/DataSecure"
LABEL org.opencontainers.image.description="AI/ML Security Scanner for datasets, models, source code, and configurations"
LABEL org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY pyproject.toml README.md LICENSE ./
COPY datasecure/ ./datasecure/

RUN pip install --no-cache-dir .

RUN groupadd --system datasecure && \
    useradd --system \
    --gid datasecure \
    --create-home \
    --home-dir /home/datasecure \
    --shell /usr/sbin/nologin \
    datasecure

USER datasecure

ENTRYPOINT ["datasecure"]
CMD ["--help"]

