import { spawnSync } from "node:child_process";
import {
  lstatSync,
  readFileSync,
} from "node:fs";
import { optionalConfigResult } from "./subscription-models.mjs";

function required(name) {
  const value = process.env[name]?.trim();
  if (!value) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return value;
}

function positiveInteger(name) {
  const raw = required(name);
  // Number.parseInt truncates at the first non-digit rather than
  // validating the whole string ("8192.5" -> 8192, "4096abc" -> 4096) -
  // this is the one function responsible for validating contextWindow/
  // maxTokens, which the check below relies on being exact.
  if (!/^[0-9]+$/.test(raw)) {
    throw new Error(`${name} must be a positive integer`);
  }
  const value = Number.parseInt(raw, 10);
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new Error(`${name} must be a positive integer`);
  }
  return value;
}

function optionalList(name) {
  const value = process.env[name]?.trim();
  if (!value) {
    return [];
  }
  return value
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function enumValue(name, allowed) {
  const value = required(name);
  if (!allowed.includes(value)) {
    throw new Error(`${name} must be one of: ${allowed.join(", ")}`);
  }
  return value;
}

function enumValueOr(name, fallback, allowed) {
  const value = process.env[name]?.trim() || fallback;
  if (!allowed.includes(value)) {
    throw new Error(`${name} must be one of: ${allowed.join(", ")}`);
  }
  return value;
}

function runCli(args, redactIndexes = []) {
  const result = spawnSync("openclaw", args, {
    cwd: process.env.HOME,
    env: process.env,
    stdio: "inherit",
  });

  if (result.error) {
    throw result.error;
  }
  if (result.status !== 0) {
    const displayArgs = args.map((arg, index) => (redactIndexes.includes(index) ? "<redacted>" : arg));
    throw new Error(`OpenClaw command failed: ${displayArgs.join(" ")}`);
  }
}

function runCliJson(args) {
  const result = spawnSync("openclaw", args, {
    cwd: process.env.HOME,
    env: process.env,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });

  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(`OpenClaw command failed: ${args.join(" ")}: ${result.stderr.trim()}`);
  }
  try {
    return JSON.parse(result.stdout);
  } catch (error) {
    throw new Error(`OpenClaw command did not return JSON: ${args.join(" ")}: ${error.message}`);
  }
}

function setConfig(path, value, options = [], { sensitive = false } = {}) {
  // sensitive=true keeps the value out of the thrown error message (and
  // therefore out of container logs) if this specific call fails; it cannot
  // hide the value from this process's own argv/environ while it runs -
  // that is an inherent property of shelling out to a third-party CLI.
  runCli(["config", "set", path, value, ...options], sensitive ? [3] : []);
}

function unsetConfig(path) {
  const result = spawnSync("openclaw", ["config", "unset", path], {
    cwd: process.env.HOME,
    env: process.env,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (result.error) throw result.error;
  // OpenClaw 2026.9 returns non-zero for an already-absent path.  Treat only
  // that documented condition as an idempotent no-op; every other failure
  // still stops deployment rather than leaving retired Docker settings live.
  if (result.status !== 0) {
    const detail = `${result.stdout || ""}\n${result.stderr || ""}`;
    if (detail.includes("Config path not found")) return;
    throw new Error(`OpenClaw config unset failed: ${path}: ${detail.trim()}`);
  }
}

function optionalConfig(path) {
  const result = spawnSync("openclaw", ["config", "get", path, "--json"], {
    cwd: process.env.HOME, env: process.env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
  });
  return optionalConfigResult(path, result, process.env.OPENCLAW_PROFILE?.trim() || "");
}

function removeDisabledAgent(agentId) {
  const existing = optionalConfig(`agents.entries.${agentId}`);
  if (Object.keys(existing).length === 0) return;
  if (!isTenantGateway) {
    throw new Error("Automatic optional-agent deletion is restricted to owner-bound tenant Gateways");
  }
  // root-prestart archived the owner-bound state before privileges were
  // dropped. The native CLI still owns the config mutation as UID 10000.
  runCli(["agents", "delete", "--force", agentId]);
}

function isEnabled(name) {
  return ["1", "true", "yes", "on"].includes(process.env[name]?.trim().toLowerCase());
}

// API-key profiles are a higher-priority credential source than the managed
// provider config below. A previous profile with the old agentgateway token
// made OpenClaw send a 401 even though models.providers.agentgateway.apiKey had
// already been updated. Remove only this local provider's profiles; OAuth or
// API-key profiles for every other provider remain untouched.
function clearAgentgatewayAuthProfiles() {
  const listed = runCliJson(["models", "auth", "list", "--agent", "main", "--json"]);
  const profiles = Array.isArray(listed) ? listed : listed?.profiles;
  if (!Array.isArray(profiles)) {
    throw new Error("OpenClaw auth profile list has an unexpected JSON shape");
  }

  for (const profile of profiles) {
    if (profile?.provider !== "agentgateway" || typeof profile.id !== "string" || profile.id === "") continue;
    runCli(["models", "auth", "logout", "--agent", "main", "--yes", profile.id]);
  }
}

const modelId = required("OPENCLAW_CHAT_MODEL_ID");
const sourceModel = required("OPENCLAW_CHAT_MODEL_SOURCE");
const transitionModelId = process.env.OPENCLAW_CHAT_TRANSITION_MODEL_ID?.trim() || "";
if (transitionModelId && !/^migration\/chat-[0-9a-f]{24}$/.test(transitionModelId)) {
  throw new Error("OPENCLAW_CHAT_TRANSITION_MODEL_ID is invalid");
}
const contextWindow = positiveInteger("OPENCLAW_CHAT_CONTEXT_LENGTH");
const maxTokens = positiveInteger("OPENCLAW_MAX_TOKENS");
const baseUrl = required("OPENCLAW_AGENTGATEWAY_BASE_URL");
const providerTimeoutSeconds = positiveInteger("OPENCLAW_PROVIDER_TIMEOUT_SECONDS");
const agentgatewayToken = required("AGENTGATEWAY_TOKEN");
const authentikTrustedProxyEnabled = isEnabled("OPENCLAW_AUTHENTIK_TRUSTED_PROXY_ENABLED");
const gatewayToken = authentikTrustedProxyEnabled ? null : required("OPENCLAW_GATEWAY_TOKEN");
const publicOrigin = new URL(required("OPENCLAW_PUBLIC_ORIGIN"));
const trustedProxies = optionalList("OPENCLAW_TRUSTED_PROXIES");
const tenantAuthentikUid = process.env.OPENCLAW_TENANT_AUTHENTIK_UID?.trim().toLowerCase() ?? "";
const isTenantGateway = Boolean(process.env.OPENCLAW_TENANT_ID?.trim());
const modelRef = `agentgateway/${modelId}`;
const providerModelsRaw = process.env.OPENCLAW_PROVIDER_MODELS?.trim()
  || process.env.OPENCLAW_OPENROUTER_MODELS?.trim() || "[]";
let providerModelIds;
try { providerModelIds = JSON.parse(providerModelsRaw); }
catch { throw new Error("OPENCLAW_PROVIDER_MODELS must be a JSON array of exact provider/model IDs"); }
if (!Array.isArray(providerModelIds) || providerModelIds.length > 128 ||
    providerModelIds.some((id) => typeof id !== "string" ||
      (!(transitionModelId && id === transitionModelId)
        && !/^[a-z][a-z0-9-]{0,23}\/[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$/.test(id))
      || id.includes("*") || id.includes("..")) ||
    new Set(providerModelIds).size !== providerModelIds.length) {
  throw new Error("OPENCLAW_PROVIDER_MODELS contains invalid or duplicate model IDs");
}
const supportedAgents = new Set(["main", "codex", "claude", "kimi"]);
let enabledAgents;
try {
  enabledAgents = JSON.parse(process.env.OPENCLAW_ENABLED_AGENTS?.trim() || '["main"]');
} catch {
  throw new Error("OPENCLAW_ENABLED_AGENTS must be a JSON array");
}
if (!Array.isArray(enabledAgents) || enabledAgents.length < 1 || enabledAgents.length > supportedAgents.size
    || enabledAgents.some((id) => typeof id !== "string" || !supportedAgents.has(id))
    || new Set(enabledAgents).size !== enabledAgents.length || !enabledAgents.includes("main")) {
  throw new Error("OPENCLAW_ENABLED_AGENTS must contain Main and only unique supported agents");
}
const optionalAgents = enabledAgents.filter((id) => id !== "main");
let allowedModelIds;
try {
  allowedModelIds = JSON.parse(process.env.OPENCLAW_ALLOWED_MODELS?.trim() || '["local-qwen"]');
} catch {
  throw new Error("OPENCLAW_ALLOWED_MODELS must be a JSON array");
}
if (!Array.isArray(allowedModelIds) || allowedModelIds.length < 1 || allowedModelIds.length > 129
    || allowedModelIds.some((id) => typeof id !== "string")
    || new Set(allowedModelIds).size !== allowedModelIds.length
    || allowedModelIds.some((id) => id !== "local-qwen"
      && !(transitionModelId && id === transitionModelId)
      && (!/^[a-z][a-z0-9-]{0,23}\/[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$/.test(id) || id.includes("..")))) {
  throw new Error("OPENCLAW_ALLOWED_MODELS contains an invalid or duplicate model ID");
}
const selectedProviderModels = allowedModelIds.filter((id) => id !== "local-qwen");
if (selectedProviderModels.some((id) => !providerModelIds.includes(id))
    || new Set(providerModelIds).size !== selectedProviderModels.length
    || providerModelIds.some((id) => !selectedProviderModels.includes(id))) {
  throw new Error("OPENCLAW_ALLOWED_MODELS includes a model outside this user's provider catalog");
}
let providerModelMetadataRows;
try {
  providerModelMetadataRows = JSON.parse(process.env.OPENCLAW_PROVIDER_MODEL_METADATA?.trim() || "[]");
} catch {
  throw new Error("OPENCLAW_PROVIDER_MODEL_METADATA must be a JSON array");
}
if (!Array.isArray(providerModelMetadataRows) || providerModelMetadataRows.length > 128) {
  throw new Error("OPENCLAW_PROVIDER_MODEL_METADATA contains an invalid model list");
}
const providerModelMetadata = new Map();
for (const row of providerModelMetadataRows) {
  const tags = row?.providerOnly;
  // A verified local llama.cpp instance has native limits, not an external
  // provider-tag allowlist. External provider metadata still requires tags.
  const localModel = typeof row?.id === "string"
    && (row.id.startsWith("local/") || (transitionModelId && row.id === transitionModelId));
  const fields = Object.keys(row ?? {}).sort().join(",");
  const validFields = localModel
    ? ["contextWindow,id,maxTokens,reasoning", "contextWindow,id,reasoning"].includes(fields)
    : ["contextWindow,id,providerOnly,reasoning", "contextWindow,id,maxTokens,providerOnly,reasoning"].includes(fields);
  if (!row || typeof row !== "object"
      || !validFields
      || typeof row.id !== "string" || !selectedProviderModels.includes(row.id)
      || !Number.isSafeInteger(row.contextWindow) || row.contextWindow <= 0
      || (row.maxTokens !== undefined && (!Number.isSafeInteger(row.maxTokens)
        || row.maxTokens <= 0 || row.maxTokens > row.contextWindow))
      || typeof row.reasoning !== "boolean"
      || (!localModel && (!Array.isArray(tags) || tags.length < 1 || tags.length > 128
        || tags.some((tag) => typeof tag !== "string"
          || !/^[a-z0-9][a-z0-9._-]{0,30}(?:\/[a-z0-9][a-z0-9._-]{0,30}){0,3}$/.test(tag))
        || new Set(tags).size !== tags.length))
      || providerModelMetadata.has(row.id)) {
    throw new Error("OPENCLAW_PROVIDER_MODEL_METADATA contains invalid endpoint limits");
  }
  providerModelMetadata.set(row.id, row);
}
if (selectedProviderModels.some((id) => id.startsWith("routerai/") && !providerModelMetadata.has(id))) {
  throw new Error("RouterAI models require verified context and endpoint metadata");
}
if (!allowedModelIds.includes("local-qwen")) allowedModelIds.unshift("local-qwen");
const allowedModelRefs = [...new Set(allowedModelIds.map((id) => id === "local-qwen" ? modelRef : `agentgateway/${id}`))];
const readonlyMcpEnabled = isEnabled("OPENCLAW_READONLY_MCP_ENABLED");
const readonlyMcpBaseUrl = readonlyMcpEnabled ? new URL(required("OPENCLAW_READONLY_MCP_BASE_URL")) : null;
const readonlyMcpPathPrefix = readonlyMcpEnabled
  ? required("OPENCLAW_READONLY_MCP_PATH_PREFIX")
  : "/mcp/work";
const coderMcpEnabled = isEnabled("OPENCLAW_CODER_MCP_ENABLED");
const sandboxMode = enumValueOr("OPENCLAW_SANDBOX_MODE", isTenantGateway ? "non-main" : "off", ["off", "non-main", "all"]);
const sandboxBackend = enumValueOr("OPENCLAW_SANDBOX_BACKEND", isTenantGateway ? "ssh" : "docker", ["docker", "ssh"]);
const sandboxWorkspaceAccess = isTenantGateway ? "rw" : "none";
const sandboxSsh = sandboxBackend === "ssh" ? {
  target: required("OPENCLAW_SANDBOX_TARGET"),
  command: required("OPENCLAW_SANDBOX_SSH_COMMAND"),
  workspaceRoot: required("OPENCLAW_SANDBOX_WORKSPACE_ROOT"),
  identityFile: required("OPENCLAW_SANDBOX_SSH_KEY_FILE"),
  knownHostsFile: required("OPENCLAW_SANDBOX_KNOWN_HOSTS_FILE"),
  strictHostKeyChecking: true,
  updateHostKeys: false,
} : null;
const lancedbEnabled = isEnabled("OPENCLAW_LANCEDB_ENABLED");
const lancedb = lancedbEnabled
  ? {
      dbPath: required("OPENCLAW_LANCEDB_DB_PATH"),
      embedding: {
        // Keep the token symbolic in persistent config. OpenClaw expands it
        // at runtime, so the Docker secret never lands in openclaw.json.
        apiKey: process.env.OPENCLAW_EMBEDDING_TOKEN
          ? "${OPENCLAW_EMBEDDING_TOKEN}" : "${AGENTGATEWAY_TOKEN}",
        baseUrl,
        model: required("OPENCLAW_LANCEDB_EMBEDDING_MODEL"),
        dimensions: positiveInteger("OPENCLAW_LANCEDB_EMBEDDING_DIMENSIONS"),
      },
      autoRecall: true,
      autoCapture: false,
    }
  : null;

if (maxTokens >= contextWindow) {
  throw new Error("OPENCLAW_MAX_TOKENS must be smaller than OPENCLAW_CHAT_CONTEXT_LENGTH");
}

// The check above only rejects the degenerate case - it enforces no actual
// safety MARGIN for input/history. The only real backstop is
// the installation's apply-model-profile.sh and its own
// divisor/floor/cap policy (1/4 of context, following a real 2026-09-06 OOM
// incident where a stale session's oversized maxTokens left almost no
// margin) - that policy is installation-specific, so a different/future
// installation, or a manual `docker service update --env-add
// OPENCLAW_MAX_TOKENS=...`, had no backstop here at all. Cap at half of
// context as a broad safety net - well above that installation's own
// tighter 1/4 policy, so it never conflicts with it, but still catches a
// clearly dangerous configuration reaching this file directly.
if (maxTokens > contextWindow / 2) {
  throw new Error(
    `OPENCLAW_MAX_TOKENS (${maxTokens}) leaves too little of OPENCLAW_CHAT_CONTEXT_LENGTH (${contextWindow}) for input/history - keep it at or below half of the context window`,
  );
}

if (publicOrigin.protocol !== "https:" || publicOrigin.pathname !== "/") {
  throw new Error("OPENCLAW_PUBLIC_ORIGIN must be an HTTPS origin without a path");
}

if (authentikTrustedProxyEnabled && trustedProxies.length === 0) {
  throw new Error("OPENCLAW_TRUSTED_PROXIES is required when Authentik trusted-proxy mode is enabled");
}

if (readonlyMcpBaseUrl && readonlyMcpBaseUrl.protocol !== "https:") {
  throw new Error("OPENCLAW_READONLY_MCP_BASE_URL must be an HTTPS origin");
}

if (!/^\/mcp\/[a-z][a-z0-9-]{0,62}$/.test(readonlyMcpPathPrefix)) {
  throw new Error("OPENCLAW_READONLY_MCP_PATH_PREFIX must match /mcp/<lowercase-slug>");
}

const provider = {
  baseUrl,
  apiKey: agentgatewayToken,
  // Agentgateway advertises the local Agentgateway backend as Chat
  // Completions, not as a full Responses implementation. In particular,
  // an OpenClaw transcript can contain its own role-less `compaction`
  // records; the Responses adapter forwards those raw records into
  // `input`, which Agentgateway correctly rejects as an invalid InputParam.
  // The Chat Completions adapter serializes ordinary conversation messages
  // instead, preserving the existing Agentgateway -> llama.cpp path and its
  // tool-call handling.
  api: "openai-completions",
  // The model lifecycle is owned by Agentgateway/model-apply. Do not probe its
  // non-OpenAI /api/v1/models preload endpoint through agentgateway.
  params: { preload: false },
  timeoutSeconds: providerTimeoutSeconds,
  // During an owner-bound cutover the temporary route is listed only in this
  // Gateway's per-user allowlist. Agentgateway independently authorizes the
  // exact route with the owner's model-access token.
  models: [
    {
      id: modelId,
      name: modelId,
      reasoning: providerModelMetadata.get(modelId)?.reasoning ?? true,
      input: ["text", "image"],
      cost: {
        input: 0,
        output: 0,
        cacheRead: 0,
        cacheWrite: 0,
      },
      contextWindow,
      maxTokens,
      ...(providerModelMetadata.get(modelId)?.reasoning === false ? {} : {
        // Without this block OpenClaw sends no reasoning control to the
        // backend. Keep the existing Qwen effort mapping for supported local
        // chat models; candidate metadata can disable reasoning explicitly.
        compat: {
          supportsReasoningEffort: true,
          supportedReasoningEfforts: ["none", "low", "medium", "xhigh"],
          reasoningEffortMap: { off: "none", minimal: "low", high: "xhigh", max: "xhigh" },
        },
      }),
    },
    // Provider metadata is installation-owned and bound to the exact
    // endpoint tags Agentgateway allows. Keep the public API IDs unchanged.
    ...providerModelIds.filter((id) => id !== modelId).map((id) => {
      const metadata = providerModelMetadata.get(id);
      if (!metadata) return { id, name: id };
      return {
        id,
        name: id,
        reasoning: metadata.reasoning,
        contextWindow: metadata.contextWindow,
        ...(metadata.maxTokens !== undefined ? { maxTokens: metadata.maxTokens } : {}),
        ...(metadata.reasoning ? { compat: { supportsReasoningEffort: true } } : {}),
      };
    }),
  ],
};

const gatewayAuth = authentikTrustedProxyEnabled
  ? {
      mode: "trusted-proxy",
      allowTailscale: false,
      // OpenClaw 2026.10.2 stores trusted identity-specific operator scopes
      // on gateway.auth, alongside trustedProxy. A tenant Gateway has one
      // verified Authentik UID, so only that owner receives operator.admin.
      // This is connection identity policy, not a persisted device grant.
      ...(isTenantGateway ? { identityScopes: { [tenantAuthentikUid]: ["operator.admin"] } } : {}),
      trustedProxy: {
        // Authentik documents this as a stable hashed identifier, unlike a
        // mutable username or email. ai02 Nginx overwrites it from the
        // forward-auth response and strips every client-supplied variant.
        userHeader: "x-authentik-uid",
        requiredHeaders: ["x-forwarded-host", "x-forwarded-proto", "x-authentik-meta-provider"],
        allowUsers: (() => {
          const users = optionalList("OPENCLAW_TRUSTED_PROXY_ALLOW_USERS");
          const tenantId = process.env.OPENCLAW_TENANT_ID?.trim();
          const tenantSubject = process.env.OPENCLAW_TENANT_SUBJECT?.trim();
          const subjectPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
          const authentikUidPattern = /^[0-9a-f]{64}$/i;
          if (tenantId) {
            // Authentik's proxy header is its stable hashed UID, not the
            // immutable OIDC UUID subject used by the tenant registry.
            // Keep both values pinned so the route key cannot replace the
            // controller's issuer+subject ownership binding.
            if (!subjectPattern.test(tenantSubject ?? "")
                || !authentikUidPattern.test(tenantAuthentikUid ?? "")
                || users.length !== 1
                || users[0].toLowerCase() !== tenantAuthentikUid) {
              throw new Error("A tenant Gateway must allow exactly its verified Authentik UID and immutable subject");
            }
          } else if (users.some((user) => !subjectPattern.test(user))) {
            // Preserve the legacy shared Gateway contract. Only a tenant
            // Gateway may use Authentik's hashed UID as its allowUsers key.
            throw new Error("OPENCLAW_TRUSTED_PROXY_ALLOW_USERS must contain Authentik UUID subjects");
          }
          return users;
        })(),
        // The legacy shared runtime may receive trusted requests from the
        // profile's Swarm Nginx. Tenant Gateways are reached only from the
        // Swarm ingress and must not accept a loopback bypass.
        // A tenant Gateway must not accept browser/device-auth requests that
        // bypass the Authentik ingress via its own loopback listener. The
        // legacy shared runtime keeps its historical loopback behavior.
        allowLoopback: process.env.OPENCLAW_TRUSTED_PROXY_ALLOW_LOOPBACK === undefined
          ? !isTenantGateway
          : isEnabled("OPENCLAW_TRUSTED_PROXY_ALLOW_LOOPBACK"),
        deviceAutoApprove: {
          enabled: true,
          scopes: ["operator.read", "operator.write", "operator.approvals", "operator.questions"],
        },
      },
    }
  : {
      mode: "token",
      token: gatewayToken,
      allowTailscale: false,
    };

clearAgentgatewayAuthProfiles();

setConfig("gateway.mode", JSON.stringify("local"), ["--strict-json"]);
// Kept in sync by hand with entrypoint.sh's own `--bind lan` CLI flag on
// `openclaw gateway run` - not derived from one another, same kind of
// gotcha already noted elsewhere in this repo for other "kept in sync by
// hand" pairs (e.g. compose.yaml's AUTHENTIK_BOOTSTRAP_USERNAME).
setConfig("gateway.bind", JSON.stringify("lan"), ["--strict-json"]);
// Replace the complete object: this removes a persisted token when switching
// an existing Gateway state to the mutually exclusive trusted-proxy mode.
setConfig("gateway.auth", JSON.stringify(gatewayAuth), ["--strict-json"], { sensitive: !authentikTrustedProxyEnabled });
setConfig("gateway.trustedProxies", JSON.stringify(trustedProxies), ["--strict-json"]);
setConfig("gateway.allowRealIpFallback", JSON.stringify(false), ["--strict-json"]);
setConfig("gateway.controlUi.enabled", JSON.stringify(true), ["--strict-json"]);
// File/binary links are constructed by the gateway itself. Persist the
// externally reachable origin, otherwise a replaced sandbox can make links
// fall back to its internal localhost address.
setConfig("gateway.publicOrigin", JSON.stringify(publicOrigin.origin), ["--strict-json"]);
setConfig(
  "gateway.controlUi.allowedOrigins",
  JSON.stringify([publicOrigin.origin]),
  ["--strict-json"],
);
setConfig("models.mode", JSON.stringify("merge"), ["--strict-json"]);
// No --merge on these two: this container's entrypoint runs on every start,
// including after model-apply switches the active model, and `provider`
// above is always a complete, self-sufficient object for the CURRENT model
// only. --merge on an array/map path appends by id/key instead of
// replacing - across repeated model switches this silently accumulated one
// stale entry per former default model in models.providers.agentgateway.models
// and agents.defaults.models, each still carrying whatever
// contextWindow/maxTokens applied when IT was current. A pre-existing
// OpenClaw session pinned to one of those old entries could still
// successfully request that model by name, forcing Agentgateway to load it
// alongside the current one - two large models sharing this host's fixed
// VRAM aperture is what caused a real kernel OOM on 2026-09-06 (see
// project_ai_stand_openclaw_jit_oom_incident memory notes). Every other
// setConfig call in this file already omits --merge and is confirmed (via
// live `cat openclaw.json`) to fully replace at its path with no
// accumulation. models.providers.agentgateway behaves the same way with plain
// --strict-json. agents.defaults.models is treated by openclaw's CLI as a
// "protected" path, though - confirmed live: omitting --merge there made
// the container crash-loop with "Refusing to replace agents.defaults.models
// ... Use --merge to merge object values or --replace to replace
// intentionally", so it needs --replace instead to get the same
// full-replace behavior without silently re-merging the old entries back.
// sensitive=true: provider now embeds a real agentgateway bearer token
// (previously the harmless constant "agentgateway"), so keep it out of a
// thrown-error message the way gatewayToken already is below.
setConfig("models.providers.agentgateway", JSON.stringify(provider), ["--strict-json"], { sensitive: true });
setConfig("agents.defaults.model.primary", JSON.stringify(modelRef), ["--strict-json"]);
// With the reasoning map above a session that never chose a level would start at
// "medium"; the local model used to think at its template default (xhigh). Keep
// that, and let people lower it per session with /think.
setConfig("agents.defaults.thinkingDefault", JSON.stringify("xhigh"), ["--strict-json"]);
const selectableModels = Object.fromEntries(allowedModelRefs.map((ref) => {
  const isLocalModel = ref === modelRef;
  const id = isLocalModel ? modelId : ref.slice("agentgateway/".length);
  const metadata = providerModelMetadata.get(id);
  return [ref, {
    alias: isLocalModel ? `local/${modelId}` : id,
    ...(metadata?.reasoning ? { params: { thinking: "medium" } } : {}),
  }];
}));
setConfig(
  "agents.defaults.models",
  JSON.stringify(selectableModels),
  ["--strict-json", "--replace"],
);
setConfig(
  "agents.defaults.modelPolicy.allow",
  JSON.stringify(allowedModelRefs),
  ["--strict-json"],
);
setConfig(
  "agents.entries.main.modelPolicy",
  JSON.stringify({ ...optionalConfig("agents.entries.main.modelPolicy"), allow: allowedModelRefs }),
  ["--strict-json"],
);
setConfig("agents.entries.main.name", JSON.stringify("Main"), ["--strict-json"]);

const agentNames = { codex: "Codex", claude: "Claude", kimi: "Kimi" };
const acpxAgents = Object.fromEntries(optionalAgents.map((agentId) => [agentId, {
  command: "/usr/local/bin/openclaw-sandbox-acp",
  args: [agentId],
}]));
setConfig("plugins.entries.acpx.enabled", JSON.stringify(optionalAgents.length > 0), ["--strict-json"]);
setConfig("acp.allowedAgents", JSON.stringify(optionalAgents), ["--strict-json"]);
if (optionalAgents.length > 0) {
  // The image-owned wrapper needs the owner's sandbox target and SSH agent.
  // It gives OpenSSH a fixed environment and the remote launcher clears
  // provider/API keys before starting each native CLI.
  setConfig("plugins.entries.acpx.config", JSON.stringify({
    agents: acpxAgents,
    agentProcessEnvAllow: ["OPENCLAW_SANDBOX_TARGET", "SSH_AUTH_SOCK"],
  }), ["--strict-json"]);
} else {
  unsetConfig("plugins.entries.acpx.config");
}
for (const agentId of ["codex", "claude", "kimi"]) {
  if (!optionalAgents.includes(agentId)) {
    removeDisabledAgent(agentId);
    continue;
  }
  const workspace = `/home/ai/.openclaw/sandboxes/${agentId}`;
  setConfig(`agents.entries.${agentId}`, JSON.stringify({
    name: agentNames[agentId],
    workspace,
    runtime: {
      type: "acp",
      acp: {
        agent: agentId,
        backend: "acpx",
        mode: "persistent",
        cwd: workspace,
      },
    },
  }), ["--strict-json"]);
}
setConfig("plugins.entries.codex.enabled", JSON.stringify(false), ["--strict-json"]);
unsetConfig("plugins.entries.codex.config");
setConfig("plugins.entries.anthropic.enabled", JSON.stringify(false), ["--strict-json"]);
unsetConfig("plugins.entries.anthropic.config");

if (readonlyMcpBaseUrl) {
  // Per-requester OAuth isolates the Authentik grant of every sender. The
  // resource server then maps the JWT subject to that person's account in
  // the shared read-only MCP backend. Do not replace mcp.servers as a whole: it
  // would erase a user's separately managed personal MCP configuration.
  const remoteMcp = (path) => ({
    url: new URL(path, readonlyMcpBaseUrl).toString(),
    transport: "streamable-http",
    auth: "oauth",
    oauth: { identity: "per-requester", scope: "openid profile email groups" },
    requestTimeoutMs: 86400000,
    connectionTimeoutMs: 30000,
    sslVerify: true,
  });
  setConfig("mcp.servers.aiStandReadonly", JSON.stringify(remoteMcp(readonlyMcpPathPrefix)), ["--strict-json"]);
  for (const retired of ["jiraReadonly", "confluenceReadonly", "imapReadonly", "webdavReadonly"]) {
    unsetConfig(`mcp.servers.${retired}`);
  }
  // "Personal MCP" lived on MetaMCP, which was removed on 2026-10-23; drop the
  // entry an older init left in openclaw.json.
  unsetConfig("mcp.servers.personalMcp");
} else {
  for (const managed of ["aiStandReadonly", "jiraReadonly", "confluenceReadonly", "imapReadonly", "webdavReadonly"]) {
    unsetConfig(`mcp.servers.${managed}`);
  }
}

if (coderMcpEnabled) {
  const coderMcpUrl = new URL(required("OPENCLAW_CODER_MCP_URL"));
  if (coderMcpUrl.protocol !== "https:" || coderMcpUrl.pathname !== "/api/experimental/mcp/http"
      || coderMcpUrl.username || coderMcpUrl.password || coderMcpUrl.search || coderMcpUrl.hash) {
    throw new Error("OPENCLAW_CODER_MCP_URL must be the exact HTTPS Coder MCP endpoint");
  }
  setConfig("mcp.servers.aiStandCoder", JSON.stringify({
    url: coderMcpUrl.toString(),
    transport: "streamable-http",
    auth: "oauth",
    // Coder's composite scope preserves the signed-in Coder user's rights;
    // it does not elevate a normal member to an administrator.
    oauth: { identity: "per-requester", scope: "coder:all" },
    requestTimeoutMs: 86400000,
    connectionTimeoutMs: 30000,
    sslVerify: true,
  }), ["--strict-json"]);
} else {
  unsetConfig("mcp.servers.aiStandCoder");
}

// Legacy shared-Gateway Telegram settings. Personal Gateway values are reconciled
// by reconciles/openclaw/tenants/reconcile.py from that owner's Authentik attributes; the
// personal bot token is mounted as a versioned Docker Secret.
//
// This block remains for an installation that still runs the legacy shared service. It is not the source of truth for
// tenant Gateways.
const TELEGRAM_FIXED_IDS_FILE = `${process.env.HOME}/.openclaw/telegram-static-allow-from.json`;
const TELEGRAM_TOKEN_FILE = process.env.OPENCLAW_TELEGRAM_TOKEN_FILE?.trim()
  || `${process.env.HOME}/.openclaw/telegram-bot-token`;
const TELEGRAM_GROUP_ID = /^-[1-9][0-9]{4,19}$/;
const TELEGRAM_TOPIC_ID = /^(?:[1-9][0-9]{0,9}|\*)$/;
const TELEGRAM_AGENT_ID = /^[a-z][a-z0-9_-]{0,31}$/;
const TELEGRAM_DEFAULT_AGENT = "main";

function telegramIds(raw, label) {
  let parsed;
  try { parsed = JSON.parse(raw); } catch { throw new Error(`${label} must be a JSON array of Telegram user ids`); }
  if (!Array.isArray(parsed)) throw new Error(`${label} must be a JSON array of Telegram user ids`);
  return parsed.map((value) => {
    const text = String(value).trim();
    if (!/^[1-9][0-9]{4,14}$/.test(text)) throw new Error(`${label} holds an invalid Telegram user id`);
    return text;
  });
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

// {"<group id>": {"requireMention": true, "topics": {"<topic id>": "<agent id>"}}} -> the entries of channels.telegram.groups
// without their allowFrom. Anything outside that shape stops the start: a half-read list could drop a group silently.
function telegramGroups(raw, allowedAgents = null) {
  const label = "OPENCLAW_TELEGRAM_GROUPS";
  let parsed;
  try { parsed = JSON.parse(raw); } catch { throw new Error(`${label} must be a JSON object`); }
  if (!isPlainObject(parsed)) throw new Error(`${label} must be a JSON object`);
  if (allowedAgents !== null && Object.keys(parsed).length > 1) {
    throw new Error(`${label} accepts one owner group per personal bot`);
  }
  const groups = {};
  for (const [groupId, group] of Object.entries(parsed)) {
    if (!TELEGRAM_GROUP_ID.test(groupId) || !isPlainObject(group)) throw new Error(`${label} holds an invalid group`);
    if (Object.keys(group).some((key) => key !== "requireMention" && key !== "topics")) {
      throw new Error(`${label} holds an unknown group setting`);
    }
    const requireMention = group.requireMention ?? true;
    const topics = group.topics ?? {};
    if (typeof requireMention !== "boolean" || !isPlainObject(topics)) throw new Error(`${label} holds an invalid group`);
    const entry = { requireMention, groupPolicy: "allowlist" };
    for (const [topicId, agentId] of Object.entries(topics)) {
      if (!TELEGRAM_TOPIC_ID.test(topicId) || typeof agentId !== "string" || !TELEGRAM_AGENT_ID.test(agentId)) {
        throw new Error(`${label} holds an invalid topic`);
      }
      if (allowedAgents !== null && (topicId === "*" || !allowedAgents.includes(agentId))) {
        throw new Error(`${label} maps a topic to a disabled or wildcard agent`);
      }
      entry.topics = { ...entry.topics, [topicId]: { agentId } };
    }
    if (allowedAgents !== null && Object.keys(parsed).length > 0) {
      const mappedAgents = Object.values(topics);
      if (mappedAgents.length !== allowedAgents.length
          || new Set(mappedAgents).size !== allowedAgents.length
          || !allowedAgents.every((agentId) => mappedAgents.includes(agentId))) {
        throw new Error(`${label} must assign one forum topic to every enabled agent`);
      }
    }
    groups[groupId] = entry;
  }
  return groups;
}

function telegramTokenFilePresent() {
  try {
    const status = lstatSync(TELEGRAM_TOKEN_FILE);
    return status.isFile() && !status.isSymbolicLink() && status.size > 0;
  } catch (error) {
    if (error.code === "ENOENT") return false;
    throw error;
  }
}

const telegramAllowEnv = process.env.OPENCLAW_TELEGRAM_ALLOW_FROM?.trim();
const telegramOwnerEnv = process.env.OPENCLAW_TELEGRAM_OWNER_IDS?.trim();
const telegramGroupsEnv = process.env.OPENCLAW_TELEGRAM_GROUPS?.trim();
if (isEnabled("OPENCLAW_TELEGRAM_MANAGED")) {
  const senderId = process.env.OPENCLAW_TELEGRAM_USER_ID?.trim() || "";
  const tokenPresent = telegramTokenFilePresent();
  const requestedGroups = telegramGroupsEnv ? telegramGroups(telegramGroupsEnv, enabledAgents) : {};
  const enabled = tokenPresent && /^[1-9][0-9]{4,14}$/.test(senderId) && Object.keys(requestedGroups).length > 0;
  const strict = ["--strict-json"];
  setConfig("channels.telegram.enabled", JSON.stringify(enabled), strict);
  setConfig("channels.telegram.dmPolicy", JSON.stringify("disabled"), strict);
  setConfig("channels.telegram.groupPolicy", JSON.stringify("allowlist"), strict);
  setConfig("channels.telegram.allowFrom", JSON.stringify(enabled ? [senderId] : []), strict);
  setConfig("channels.telegram.groupAllowFrom", JSON.stringify(enabled ? [senderId] : []), strict);
  setConfig("channels.telegram.groups", JSON.stringify(enabled
    ? Object.fromEntries(Object.entries(requestedGroups).map(([id, group]) => [id, { ...group, allowFrom: [senderId] }]))
    : {}), strict);
  if (enabled) {
    const token = readFileSync(TELEGRAM_TOKEN_FILE, "utf8").trim();
    if (!/^[0-9]{6,12}:[A-Za-z0-9_-]{30,64}$/.test(token)) {
      throw new Error("Managed Telegram token has an invalid format");
    }
    setConfig("channels.telegram.tokenFile", JSON.stringify(TELEGRAM_TOKEN_FILE), strict);
    unsetConfig("channels.telegram.botToken");
  } else {
    unsetConfig("channels.telegram.tokenFile");
    unsetConfig("channels.telegram.botToken");
  }
  const currentBindings = optionalConfig("bindings");
  const bindings = Array.isArray(currentBindings)
    ? currentBindings.filter((binding) => binding?.match?.channel !== "telegram")
    : [];
  if (enabled) bindings.push({ agentId: "main", match: { channel: "telegram", accountId: "*" } });
  setConfig("bindings", JSON.stringify(bindings), strict);
  setConfig("commands.allowFrom", JSON.stringify(enabled ? { telegram: [senderId] } : {}), strict);
  const currentOwners = optionalConfig("commands.ownerAllowFrom");
  const owners = Array.isArray(currentOwners)
    ? currentOwners.filter((entry) => !String(entry).startsWith("telegram:"))
    : [];
  setConfig("commands.ownerAllowFrom", JSON.stringify(owners), strict);
  console.log(`[openclaw] Managed Telegram ${enabled ? "enabled" : "disabled"} for this Gateway`);
} else if (telegramAllowEnv || telegramGroupsEnv) {
  const telegram = optionalConfig("channels.telegram") ?? {};
  const owners = telegramOwnerEnv ? telegramIds(telegramOwnerEnv, "OPENCLAW_TELEGRAM_OWNER_IDS") : [];
  const wantedGroups = telegramGroupsEnv ? telegramGroups(telegramGroupsEnv) : null;
  const tokenFile = telegramTokenFilePresent();
  // A managed channel needs a token (the file, or one an earlier setup left in the config); without one it stays as it is.
  const configured = Object.keys(telegram).length > 0;
  if (wantedGroups && !tokenFile && !telegram.botToken) {
    console.warn(`[openclaw] Telegram groups are configured but there is no bot token (${TELEGRAM_TOKEN_FILE}); the channel stays off`);
  } else if (wantedGroups || configured) {
    let fixedIds = [];
    try {
      fixedIds = telegramIds(readFileSync(TELEGRAM_FIXED_IDS_FILE, "utf8"), TELEGRAM_FIXED_IDS_FILE);
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }
    const people = telegramAllowEnv ? telegramIds(telegramAllowEnv, "OPENCLAW_TELEGRAM_ALLOW_FROM") : [];
    const allowed = [...new Set([...fixedIds, ...people, ...owners])].sort();
    const strict = ["--strict-json"];
    if (wantedGroups) {
      setConfig("channels.telegram.enabled", JSON.stringify(true), strict);
      if (tokenFile) {
        setConfig("channels.telegram.tokenFile", JSON.stringify(TELEGRAM_TOKEN_FILE), strict);
        unsetConfig("channels.telegram.botToken");
      }
      setConfig("channels.telegram.dmPolicy", JSON.stringify("disabled"), strict);
      setConfig("channels.telegram.groupPolicy", JSON.stringify("allowlist"), strict);
      const groups = Object.fromEntries(Object.entries(wantedGroups).map(([id, group]) => [id, { ...group, allowFrom: allowed }]));
      setConfig("channels.telegram.groups", JSON.stringify(groups), strict);
      // Every Telegram chat goes to the main agent unless a topic names another one. Bindings of other channels stay.
      const bindings = optionalConfig("bindings");
      const isOurs = (binding) => binding?.match?.channel === "telegram" && binding.match.accountId === "*" && !binding.type;
      const kept = Array.isArray(bindings) ? bindings.filter((binding) => !isOurs(binding)) : [];
      kept.push({ agentId: TELEGRAM_DEFAULT_AGENT, match: { channel: "telegram", accountId: "*" } });
      setConfig("bindings", JSON.stringify(kept), strict);
    } else {
      for (const groupId of Object.keys(telegram.groups ?? {})) {
        setConfig(`channels.telegram.groups.${groupId}.allowFrom`, JSON.stringify(allowed), strict);
      }
    }
    setConfig("channels.telegram.allowFrom", JSON.stringify(allowed), strict);
    setConfig("channels.telegram.groupAllowFrom", JSON.stringify(allowed), strict);
    // Slash commands (/status, /model, ...): once commands.ownerAllowFrom names an owner, an allowlisted sender who is not
    // an owner may use only /new and /reset. commands.allowFrom makes the same list the command authorization source, so
    // every member the bot talks to may also use ordinary commands. Owner-only commands (/config, /restart, /update,
    // exec approvals, ...) are for commands.ownerAllowFrom, the Telegram owner account's own id; owners of other
    // channels stay as they are.
    setConfig("commands.allowFrom", JSON.stringify({ telegram: allowed }), strict);
    if (owners.length > 0) {
      const current = optionalConfig("commands.ownerAllowFrom");
      const others = Array.isArray(current) ? current.filter((entry) => !String(entry).startsWith("telegram:")) : [];
      setConfig("commands.ownerAllowFrom", JSON.stringify([...others, ...owners.map((id) => `telegram:${id}`)]), strict);
    }
    console.log(`[openclaw] Telegram set for ${allowed.length} user id(s), ${owners.length} owner(s)${wantedGroups ? `, ${Object.keys(wantedGroups).length} group(s)` : ""}`);
  }
}

// LM Studio is gone from this stand (llama.cpp behind Agentgateway replaced it).
// Its provider plugin ships inside OpenClaw and cannot be uninstalled, only
// disabled; an older init had enabled it.
setConfig("plugins.entries.lmstudio.enabled", JSON.stringify(false), ["--strict-json"]);
unsetConfig("plugins.entries.lmstudio.config");

if (lancedb) {
  // Only one plugin can own the memory slot. Replacing memory-core prevents
  // duplicate recall/sync work and removes its unused OpenAI dependency.
  setConfig(
    "plugins.entries.memory-lancedb",
    // LanceDB is installed from npm rather than bundled with OpenClaw.
    // Explicitly permit its recall hook to read the current conversation;
    // without this OpenClaw blocks before_prompt_build and autoRecall=true
    // is silently ineffective. autoCapture remains false in its own config.
    JSON.stringify({
      enabled: true,
      hooks: { allowConversationAccess: true },
      config: lancedb,
    }),
    ["--strict-json"],
  );
  setConfig("plugins.slots.memory", JSON.stringify("memory-lancedb"), ["--strict-json"]);
  setConfig("memory.search.enabled", JSON.stringify(true), ["--strict-json"]);
}

setConfig("agents.defaults.sandbox.mode", JSON.stringify(sandboxMode), ["--strict-json"]);
if (sandboxMode === "off") {
  unsetConfig("agents.defaults.sandbox.backend");
  unsetConfig("agents.defaults.sandbox.docker");
  unsetConfig("agents.defaults.sandbox.ssh");
} else {
  setConfig("agents.defaults.sandbox.backend", JSON.stringify(sandboxBackend), ["--strict-json"]);
  if (sandboxBackend === "docker") {
    setConfig(
      "agents.defaults.sandbox.docker",
      JSON.stringify({
        image: process.env.OPENCLAW_DOCKER_SANDBOX_IMAGE?.trim() || "openclaw-sandbox:bookworm-slim",
        containerPrefix: "openclaw-sbx-",
        network: "none",
        user: "10000:20000",
      }),
      ["--strict-json"],
    );
    unsetConfig("agents.defaults.sandbox.ssh");
  } else {
    if (!/^sandbox@sandbox-[0-9a-f]{24}$/.test(sandboxSsh.target)
        || sandboxSsh.command !== "/usr/local/bin/openclaw-sandbox-ssh"
        || sandboxSsh.workspaceRoot !== "/home/sandbox/workspaces"
        || sandboxSsh.identityFile !== "/run/secrets/openclaw-sandbox-ssh-key"
        || sandboxSsh.knownHostsFile !== "/run/ai-stand/sandbox_known_hosts") {
      throw new Error("Tenant SSH sandbox settings do not match the managed private endpoint");
    }
    setConfig("agents.defaults.sandbox.ssh", JSON.stringify(sandboxSsh), ["--strict-json"]);
    unsetConfig("agents.defaults.sandbox.docker");
  }
}
setConfig("agents.defaults.sandbox.scope", JSON.stringify("agent"), ["--strict-json"]);
setConfig("agents.defaults.sandbox.workspaceAccess", JSON.stringify(sandboxWorkspaceAccess), ["--strict-json"]);
setConfig("agents.defaults.sandbox.browser.enabled", JSON.stringify(false), ["--strict-json"]);
setConfig(
  "agents.defaults.sandbox.workspaceRoot",
  JSON.stringify("/home/ai/.openclaw/sandboxes"),
  ["--strict-json"],
);
setConfig(
  "agents.defaults.sandbox.prune",
  JSON.stringify({ idleHours: 24, maxAgeDays: 7 }),
  ["--strict-json"],
);
for (const agentId of enabledAgents) {
  // Keep each agent's local seed directory separate. The SSH backend's remote
  // workspace becomes authoritative after its initial seed.
  setConfig(
    `agents.entries.${agentId}.sandbox.workspaceRoot`,
    JSON.stringify(`/home/ai/.openclaw/sandboxes/${agentId}`),
    ["--strict-json"],
  );
  if (sandboxMode === "off" || sandboxBackend === "docker") {
    unsetConfig(`agents.entries.${agentId}.sandbox.ssh`);
  }
}

runCli(["config", "validate"]);

if (lancedb) {
  // Config validation checks the slot exists; runtime inspection additionally
  // loads LanceDB's Linux native module before the Gateway is allowed to run.
  runCli(["plugins", "inspect", "memory-lancedb", "--runtime", "--json"]);
}

console.log(`OpenClaw is configured to use ${modelRef} at ${baseUrl}`);
