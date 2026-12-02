FROM python:3.11-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE* ./deepfetch/
COPY src ./deepfetch/src
RUN pip install --no-cache-dir "./deepfetch[aes,brotli,deflate64,zstd]" "dramatiq[rabbitmq]" pymongo boto3
COPY examples/worker-pipeline/pipeline ./pipeline
