FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md ./
COPY agentgate ./agentgate
RUN pip wheel --no-cache-dir --wheel-dir /wheels ".[server]"

FROM python:3.12-slim
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin agentgate
WORKDIR /app
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir /wheels/* && rm -rf /wheels
COPY examples/policy.yaml examples/model.json /app/config/
ENV AGENTGATE_POLICY=/app/config/policy.yaml \
    AGENTGATE_MODEL=/app/config/model.json \
    AGENTGATE_AUDIT=/var/lib/agentgate/audit.jsonl \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
RUN mkdir -p /var/lib/agentgate && chown agentgate /var/lib/agentgate
USER 10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz').status==200 else 1)"
# AGENTGATE_SECRET and AGENTGATE_OPERATOR_KEY come from the secret store at runtime, never the image.
CMD ["uvicorn", "agentgate.server:app", "--host", "0.0.0.0", "--port", "8080", "--workers", "1"]
