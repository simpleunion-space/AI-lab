# syntax=docker/dockerfile:1.7

ARG BASE_IMAGE=ubuntu:26.04
FROM ${BASE_IMAGE}

ARG DEBIAN_FRONTEND=noninteractive
ARG UBUNTU_CODENAME=resolute
ARG NGINX_VERSION=1.30.8
ARG NGINX_SIGNING_FINGERPRINT=573BFD6B3D8FBC641079A6ABABF5BD827BD9BF62

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates curl gnupg openssl util-linux python3 \
    && rm -rf /var/lib/apt/lists/* \
    && curl --fail --show-error --silent --location --proto '=https' \
        https://nginx.org/keys/nginx_signing.key --output /tmp/nginx-signing.key \
    && gpg --batch --with-colons --show-keys /tmp/nginx-signing.key 2>/dev/null \
        | awk -F: -v expected="$NGINX_SIGNING_FINGERPRINT" '$1 == "fpr" && $10 == expected {found=1} END {exit !found}' \
    && gpg --batch --yes --dearmor --output /usr/share/keyrings/ai-stand-nginx.gpg /tmp/nginx-signing.key \
    && printf '%s\n' \
        'Types: deb' \
        'URIs: https://nginx.org/packages/ubuntu/' \
        "Suites: ${UBUNTU_CODENAME}" \
        'Components: nginx' \
        'Signed-By: /usr/share/keyrings/ai-stand-nginx.gpg' \
        > /etc/apt/sources.list.d/ai-stand-nginx.sources \
    && printf '%s\n' 'Package: nginx nginx-module-*' 'Pin: release o=nginx' 'Pin-Priority: 900' \
        > /etc/apt/preferences.d/ai-stand-nginx \
    && apt-get update \
    && apt-get install --yes --no-install-recommends "nginx=${NGINX_VERSION}-1~${UBUNTU_CODENAME}" \
    && test "$(nginx -v 2>&1)" = "nginx version: nginx/${NGINX_VERSION}" \
    && rm -rf /var/lib/apt/lists/* /tmp/nginx-signing.key

COPY components/nginx/config/mime.types /etc/nginx/mime.types
COPY components/nginx/config/swarm/nginx.conf /etc/nginx/nginx.conf
COPY --chmod=0755 components/nginx/docker/entrypoint.py /usr/local/sbin/ai-stand-nginx-entrypoint

ENTRYPOINT ["/usr/local/sbin/ai-stand-nginx-entrypoint"]
CMD ["nginx"]
