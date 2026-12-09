# The fan-out benchmark's image: Linux, so seek checkpoints load libz and the
# simulated 20 ms latency is not rounded to the Windows timer. deepfetch itself
# comes from the repository, mounted at /repo, so the image holds only tools.
FROM python:3.13-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends zip xz-utils bzip2 7zip ntfs-3g ewf-tools fdisk attr libwim15t64 e2fsprogs \
 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir "msgspec>=0.19" "isal>=1.7" "obstore>=0.8" "cryptography>=42" "boto3>=1.34"
# The decoder extras sit apart, on PYTHONPATH, so a run can leave them out:
# -e PYTHONPATH=/repo/src:/repo/tests:/repo/benchmarks/fanout runs pure Python.
RUN pip install --no-cache-dir --target /opt/extras libfwnt-python lzfse google-crc32c
ENV PYTHONPATH=/repo/src:/repo/tests:/repo/benchmarks/fanout:/opt/extras PYTHONUNBUFFERED=1
WORKDIR /repo
