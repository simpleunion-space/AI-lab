# syntax=docker/dockerfile:1.7

ARG BASE_IMAGE=ghcr.io/simpleunion/base:2026.10.13-1

# Existing installations can use this target to repair key-only SSH account
# and authorized-key ownership without rebuilding pinned CLI/package layers.
FROM ${BASE_IMAGE} AS key-only-repair
RUN usermod --password NP sandbox \
    && test "$(passwd -S sandbox | awk '{print $2}')" != "L" \
    && rm -f /etc/shadow- /etc/gshadow- \
    && touch -d @0 /etc/shadow
COPY --chmod=0755 components/openclaw/ssh-sandbox/entrypoint.py /usr/local/sbin/ai-stand-sandbox-entrypoint
LABEL ai-stand.openclaw-sandbox-account-auth="key-only-v1"

FROM ${BASE_IMAGE}

ARG NODE_VERSION=24.22.3

COPY docker/lib/install-node.py /tmp/install-node.py
COPY --chmod=0755 components/openclaw/docker/install-subscription-cli.py /tmp/install-subscription-cli.py

RUN apt-get update \
    && apt-get install --yes --no-install-recommends \
        bash ca-certificates coreutils findutils git openssh-server openssh-client python3 \
        procps rsync tar tini util-linux \
    && python3 /tmp/install-node.py "$NODE_VERSION" \
    && python3 /tmp/install-subscription-cli.py --root /opt/ai-stand/subscription-cli \
    && ln -s /opt/ai-stand/subscription-cli/codex/0.162.1/vendor/x86_64-unknown-linux-musl/bin/codex /usr/local/bin/codex \
    && ln -s /opt/ai-stand/subscription-cli/claude/2.1.296/claude /usr/local/bin/claude \
    && npm install --global --omit=dev \
        @agentclientprotocol/codex-acp@1.12.0 \
        @agentclientprotocol/claude-agent-acp@0.79.0 \
        @moonshot-ai/kimi-code@2.4.1 \
    && test "$(node --print 'require("/usr/local/lib/node_modules/@agentclientprotocol/codex-acp/package.json").version')" = "1.12.0" \
    && test "$(node --print 'require("/usr/local/lib/node_modules/@agentclientprotocol/claude-agent-acp/package.json").version')" = "0.79.0" \
    && test "$(node --print 'require("/usr/local/lib/node_modules/@moonshot-ai/kimi-code/package.json").version')" = "2.4.1" \
    && test -x /usr/local/bin/codex-acp \
    && test -x /usr/local/bin/claude-agent-acp \
    && test -x /usr/local/bin/kimi \
    && /usr/local/bin/codex --version | grep -Eq '(^|[^0-9])0\.162\.1([^0-9]|$)' \
    && /usr/local/bin/claude --version | grep -Eq '(^|[^0-9])2\.1\.296([^0-9]|$)' \
    && rm -f /tmp/install-node.py /tmp/install-subscription-cli.py \
    && npm cache clean --force \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 20000 sandbox \
    && useradd --uid 10000 --gid 20000 --create-home --shell /bin/bash sandbox \
    && usermod --password NP sandbox \
    && test "$(passwd -S sandbox | awk '{print $2}')" != "L" \
    && rm -f /etc/shadow- /etc/gshadow- \
    && touch -d @0 /etc/shadow \
    && install -d -o root -g root -m 0755 /run/sshd /run/ai-stand \
    && install -d -o sandbox -g sandbox -m 0700 /home/sandbox/.ssh /home/sandbox/workspaces

COPY --chmod=0644 components/openclaw/ssh-sandbox/sshd_config /etc/ssh/sshd_config
COPY --chmod=0755 components/openclaw/ssh-sandbox/entrypoint.py /usr/local/sbin/ai-stand-sandbox-entrypoint
COPY --chmod=0755 components/openclaw/ssh-sandbox/acp-agent.py /usr/local/bin/ai-stand-sandbox-acp
COPY --chmod=0755 components/openclaw/ssh-sandbox/kimi-login.py /usr/local/bin/ai-stand-kimi-login
LABEL ai-stand.openclaw-sandbox-account-auth="key-only-v1"

EXPOSE 22
ENTRYPOINT ["/usr/local/sbin/ai-stand-sandbox-entrypoint"]
