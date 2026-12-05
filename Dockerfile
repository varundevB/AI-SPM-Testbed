FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt \
    && groupadd --system --gid 10001 aispm \
    && useradd --system --uid 10001 --gid aispm --no-create-home aispm \
    && mkdir /jobs \
    && chown aispm:aispm /jobs

COPY --chown=10001:10001 ai_spm_testbed/ ./ai_spm_testbed/
USER 10001:10001
VOLUME ["/jobs"]
HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=12 \
    CMD ["python", "-c", "import pathlib,sys; sys.exit(0 if pathlib.Path('/jobs/.worker-ready').exists() else 1)"]
CMD ["python", "-m", "ai_spm_testbed.cloud_worker"]
