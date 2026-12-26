FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml requirements.lock LICENSE ./
COPY src ./src
RUN python -m venv /venv && /venv/bin/pip install --no-cache-dir -c requirements.lock .

FROM python:3.12-slim
RUN useradd --system --uid 10001 --no-create-home app
COPY --from=build /venv /venv
ENV PATH=/venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 10001
EXPOSE 8000
# One process per container so /metrics is complete; scale with replicas.
CMD ["uvicorn", "--factory", "layerwatch.api.app:serve", "--host", "0.0.0.0", "--port", "8000", \
     "--no-server-header", "--timeout-keep-alive", "15", "--timeout-graceful-shutdown", "25", \
     "--limit-concurrency", "200"]
