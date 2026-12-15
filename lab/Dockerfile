# Isolated lab: a throw-away Debian container where scenarios create real suspicious conditions.
# Nothing here touches the host or any third-party system.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends nftables procps openssh-server \
    && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd
WORKDIR /src
COPY . .
RUN pip install --no-cache-dir -e '.[dev]'
ENV AEGIS_HOME=/var/lib/aegis AEGIS_LAB=1
CMD ["python", "-m", "pytest", "-v", "-p", "no:cacheprovider", "-m", "lab", "tests/lab"]
