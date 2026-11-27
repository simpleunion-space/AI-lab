# syntax=docker/dockerfile:1.7

ARG BASE_IMAGE=ghcr.io/simpleunion/base:2026.10.13-1
FROM ${BASE_IMAGE}

RUN apt-get update \
    && apt-get install --yes --no-install-recommends python3 util-linux \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -o 10000 -g 20000 -m 0755 /opt/model-access-authorizer
COPY --chown=10000:20000 --chmod=0644 components/agentgateway/model-access-authorizer/server.py /opt/model-access-authorizer/server.py

USER 10000:20000
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
EXPOSE 8080
ENTRYPOINT ["/usr/bin/setpriv", "--no-new-privs", "--", "/usr/bin/python3", "/opt/model-access-authorizer/server.py"]
