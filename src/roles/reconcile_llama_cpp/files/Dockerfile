# syntax=docker/dockerfile:1.7
ARG BASE_IMAGE=ghcr.io/simpleunion/base:2026.10.13-1
FROM ${BASE_IMAGE}
ARG DOCKER_CLI_PACKAGE_VERSION=5:29.10.1-1~ubuntu.26.04~resolute
ARG DOCKER_COMPOSE_PLUGIN_PACKAGE_VERSION=5.2.0-1~ubuntu.26.04~resolute
RUN apt-get update \
    && apt-get install --yes --no-install-recommends python3 iproute2 openssh-client curl \
    && install -d -m 0755 /etc/apt/keyrings \
    && curl --fail --silent --show-error --location https://download.docker.com/linux/ubuntu/gpg --output /etc/apt/keyrings/docker.asc \
    && . /etc/os-release \
    && printf '%s\n' "Types: deb" "URIs: https://download.docker.com/linux/ubuntu" "Suites: ${VERSION_CODENAME}" "Components: stable" "Signed-By: /etc/apt/keyrings/docker.asc" "Architectures: $(dpkg --print-architecture)" > /etc/apt/sources.list.d/docker.sources \
    && apt-get update \
    && apt-get install --yes --no-install-recommends \
      "docker-ce-cli=${DOCKER_CLI_PACKAGE_VERSION}" \
      "docker-compose-plugin=${DOCKER_COMPOSE_PLUGIN_PACKAGE_VERSION}" \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -m 0755 /opt/ai-stand/reconciles
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp DOCKER_CONFIG=/tmp/.docker
WORKDIR /opt/ai-stand
