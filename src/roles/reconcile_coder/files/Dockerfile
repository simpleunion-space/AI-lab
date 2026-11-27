# syntax=docker/dockerfile:1.7
ARG BASE_IMAGE=ghcr.io/simpleunion/base:2026.10.13-1
FROM ${BASE_IMAGE}
RUN apt-get update \
    && apt-get install --yes --no-install-recommends python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -m 0755 /opt/ai-stand/reconciles
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp DOCKER_CONFIG=/tmp/.docker
WORKDIR /opt/ai-stand
