# syntax=docker/dockerfile:1.7

ARG BASE_IMAGE=ghcr.io/simpleunion/base:2026.10.13-1
FROM ${BASE_IMAGE} AS node-base

ARG NODE_VERSION=24.22.3

ENV IM_TZ=UTC \
    IM_UID=1000 \
    IM_GID=1000

COPY docker/lib/install-node.py /tmp/install-node.py
COPY --chmod=0755 docker/base/entrypoint.py /usr/local/bin/ai-entrypoint
RUN apt-get update \
    && apt-get install --yes --no-install-recommends python3 \
    && python3 /tmp/install-node.py "$NODE_VERSION" \
    && rm -f /tmp/install-node.py \
    && rm -rf /var/lib/apt/lists/*

ENTRYPOINT ["/usr/local/bin/ai-entrypoint"]


FROM node-base AS openclaw

ARG OPENCLAW_VERSION=2026.11.10

COPY --chmod=0755 components/openclaw/docker/patch-worker-artifact.py /tmp/patch-worker-artifact.py
COPY --chmod=0755 components/openclaw/docker/install-subscription-cli.py /tmp/install-subscription-cli.py

RUN apt-get update \
    && apt-get install --yes --no-install-recommends git openssh-client python3 \
    && npm pack --ignore-scripts --pack-destination /tmp "openclaw@${OPENCLAW_VERSION}" \
    && python3 /tmp/install-subscription-cli.py --verify-openclaw "/tmp/openclaw-${OPENCLAW_VERSION}.tgz" \
    && npm install --global --omit=dev "/tmp/openclaw-${OPENCLAW_VERSION}.tgz" \
    && python3 /tmp/patch-worker-artifact.py /usr/local/lib/node_modules/openclaw \
    && python3 /tmp/install-subscription-cli.py \
    && ln -s /opt/openclaw/subscription-cli/claude/2.1.296/claude /usr/local/bin/claude \
    && rm -f /tmp/patch-worker-artifact.py /tmp/install-subscription-cli.py "/tmp/openclaw-${OPENCLAW_VERSION}.tgz" \
    && npm cache clean --force \
    && test "$(node --print 'require("/usr/local/lib/node_modules/openclaw/package.json").version')" = "${OPENCLAW_VERSION}" \
    && openclaw --version \
    && install -d --owner=root --group=root --mode=0755 /opt/openclaw \
    && rm -rf /var/lib/apt/lists/*

COPY --chown=ai:ai --chmod=0644 components/openclaw/docker/init.mjs /opt/openclaw/init.mjs
COPY --chown=root:root --chmod=0644 components/openclaw/docker/archive-disabled-agents.mjs /opt/openclaw/archive-disabled-agents.mjs
COPY --chown=ai:ai --chmod=0644 components/openclaw/docker/subscription-models.mjs components/openclaw/docker/subscription-models.json /opt/openclaw/
COPY --chmod=0755 components/openclaw/docker/root-prestart.py /usr/local/bin/openclaw-root-prestart
COPY --chmod=0755 components/openclaw/docker/entrypoint.py /usr/local/bin/openclaw-gateway-entrypoint
COPY --chmod=0755 components/openclaw/docker/ssh-askpass.py /usr/local/bin/openclaw-ssh-askpass
COPY --chmod=0755 components/openclaw/docker/sandbox-ssh.py /usr/local/bin/openclaw-sandbox-ssh
COPY --chmod=0755 components/openclaw/docker/sandbox-acp.py /usr/local/bin/openclaw-sandbox-acp

# Git over SSH with the owner's key from Authentik. The Gitea host key is
# pinned from the installation's persistent Gitea public key and mounted
# read-only by the tenant reconciler; unknown or rotated keys fail closed.
RUN printf '%s\n' \
        '# Managed by ai-stand (docker/openclaw/Dockerfile).' \
        'Host *' \
        '  IdentityFile /run/ai-stand/ssh/id_ed25519' \
        '  IdentitiesOnly yes' \
        '  StrictHostKeyChecking yes' \
        '  UserKnownHostsFile /run/ai-stand/gitea_known_hosts' \
        '  GlobalKnownHostsFile /dev/null' \
        '  CheckHostIP no' \
        > /etc/ssh/ssh_config.d/50-ai-stand.conf
RUN install -d -m 0755 /run/ai-stand

ENV NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt \
    OPENCLAW_HOME=/home/ai \
    OPENCLAW_STATE_DIR=/home/ai/.openclaw \
    OPENCLAW_CONFIG_PATH=/home/ai/.openclaw/openclaw.json \
    OPENCLAW_WORKSPACE_DIR=/home/ai/.openclaw/workspace \
    DISABLE_AUTOUPDATER=1 \
    PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin:/home/ai/.local/bin \
    AI_ROOT_PRESTART=/usr/local/bin/openclaw-root-prestart

EXPOSE 18789

CMD ["/usr/local/bin/openclaw-gateway-entrypoint"]
