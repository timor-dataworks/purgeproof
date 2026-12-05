# Air-gapped non-root Python runtime for PurgeProof (strictly read-only)
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build
COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --no-cache-dir --prefix=/install ".[crypto,parquet,s3]"

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp

RUN useradd --system --uid 10001 --no-create-home purgeproof

COPY --from=builder /install /usr/local
USER 10001:10001

ENTRYPOINT ["purgeproof"]
CMD ["--help"]
