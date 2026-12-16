# Stage 1: Build React + Vite Admin Dashboard
FROM node:20-alpine AS dashboard-build
WORKDIR /app/dashboard
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci
COPY dashboard/ ./
RUN npm run build

# Stage 2: Lean Python 3.12 Runtime (no PyTorch required for ONNX CPU inference)
FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    OMP_NUM_THREADS=1 \
    OPENBLAS_NUM_THREADS=1 \
    GUARDRAILGATE_ONNX_INTRA_OP_THREADS=1 \
    GUARDRAILGATE_HOST=0.0.0.0 \
    GUARDRAILGATE_PORT=8080

RUN groupadd --gid 10001 guardrail \
    && useradd --uid 10001 --gid guardrail --create-home --shell /bin/false guardrail

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src/ ./src/
COPY config/ ./config/
COPY models/ ./models/
COPY --from=dashboard-build /app/dashboard/dist ./dashboard/dist

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir . \
    && mkdir -p /app/data \
    && chown -R guardrail:guardrail /app

USER guardrail
EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz')" || exit 1

CMD ["uvicorn", "guardrail_gate.api.app:app", "--host", "0.0.0.0", "--port", "8080", "--workers", "4", "--no-access-log"]
