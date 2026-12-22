# A.E.G.I.S. runtime image. To watch a host, prefer the native install (docs/INSTALL.md).
FROM python:3.15-slim
RUN apt-get update && apt-get install -y --no-install-recommends nftables procps \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/aegis
COPY pyproject.toml README.md LICENSE ./
COPY aegis ./aegis
RUN pip install --no-cache-dir . && useradd -r -s /usr/sbin/nologin aegis
ENV AEGIS_HOME=/var/lib/aegis
EXPOSE 8742
ENTRYPOINT ["aegis"]
CMD ["--help"]
