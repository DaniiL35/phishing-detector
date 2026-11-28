FROM python:3.14-slim
COPY --from=ghcr.io/astral-sh/uv:0.9.26 /uv /bin/uv

# don't run as root
RUN useradd --create-home app
WORKDIR /app
RUN chown app /app
USER app

# dependencies first, so a code change doesn't reinstall them
COPY --chown=app:app pyproject.toml uv.lock .python-version ./
RUN uv sync --frozen --no-dev --no-cache

COPY --chown=app:app . .
ENV PATH="/app/.venv/bin:$PATH"

EXPOSE 8000
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]
