FROM python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1
COPY docker/install-runtime.sh /tmp/install-runtime.sh
RUN sh /tmp/install-runtime.sh
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --no-deps --only-binary=:all: -r requirements.txt && pip check
COPY codevisor/ codevisor/
COPY tests/ tests/
COPY docker/start.sh docker/
COPY docker/confirm/ docker/confirm/
RUN useradd --create-home --uid 10001 visor && mkdir -p uploads/user_upload && chown visor uploads/user_upload
USER visor
EXPOSE 5000
CMD ["sh", "docker/start.sh"]
