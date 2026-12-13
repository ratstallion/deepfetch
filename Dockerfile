FROM python:3.13-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential
WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY src/ src/
RUN pip wheel --wheel-dir /wheels ".[aes,brotli,deflate64,lz4,lzfse,ntfs,ppmd,zstd]"

FROM python:3.13-slim
LABEL org.opencontainers.image.source="https://github.com/ratstallion/deepfetch"
ENV PYTHONDONTWRITEBYTECODE=1
RUN --mount=type=bind,from=build,source=/wheels,target=/wheels \
    pip install --no-cache-dir --no-index /wheels/*.whl && pip check
WORKDIR /data
USER 65532:65532
RUN deepfetch doctor --strict
ENTRYPOINT ["deepfetch"]
CMD ["--help"]
