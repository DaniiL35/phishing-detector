FROM python:3.14-slim

RUN useradd --create-home app
WORKDIR /app
RUN chown app /app
USER app

ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_NO_CACHE=1

# dependencies first, so a code change doesn't reinstall them
COPY --chown=app:app pyproject.toml uv.lock .python-version ./
# uv is only mounted for this step, it isn't kept in the image
RUN --mount=from=ghcr.io/astral-sh/uv:0.9.26,source=/uv,target=/bin/uv \
    uv sync --frozen --no-dev

COPY --chown=app:app . .
ENV PATH="/app/.venv/bin:$PATH"

EXPOSE 8000
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]
