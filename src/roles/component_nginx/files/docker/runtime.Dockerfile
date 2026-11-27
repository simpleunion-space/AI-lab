ARG BASE_IMAGE=ai-stand-nginx-base:1.30.8-upgrade1
FROM ${BASE_IMAGE}

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install --yes --no-install-recommends python3 \
    && rm -rf /var/lib/apt/lists/*

COPY components/nginx/config/mime.types /etc/nginx/mime.types
COPY components/nginx/config/swarm/nginx.conf /etc/nginx/nginx.conf
COPY --chmod=0755 components/nginx/docker/entrypoint.py /usr/local/sbin/ai-stand-nginx-entrypoint
ENTRYPOINT ["/usr/local/sbin/ai-stand-nginx-entrypoint"]
CMD ["nginx"]
