import {
  chmodSync,
  chownSync,
  cpSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  realpathSync,
  renameSync,
  rmSync,
  rmdirSync,
  writeFileSync,
} from "node:fs";
import { randomBytes } from "node:crypto";
import path from "node:path";

const OPTIONAL_AGENTS = ["codex", "claude", "kimi"];

function fail(message) {
  throw new Error(`OpenClaw agent-state bootstrap: ${message}`);
}

function lstatOrNull(target) {
  try {
    return lstatSync(target);
  } catch (error) {
    if (error?.code === "ENOENT") return null;
    throw error;
  }
}

function inspectTree(root, current = root) {
  const info = lstatSync(current);
  if (info.isSymbolicLink() || (!info.isDirectory() && !info.isFile())) {
    fail("optional-agent data contains a symbolic link or special file");
  }
  if (info.isDirectory()) {
    for (const entry of readdirSync(current)) inspectTree(root, path.join(current, entry));
  }
}

function chownTree(root, uid, gid) {
  const info = lstatSync(root);
  if (info.isSymbolicLink() || (!info.isDirectory() && !info.isFile())) {
    fail("restored optional-agent data contains a symbolic link or special file");
  }
  if (info.isDirectory()) {
    for (const entry of readdirSync(root)) chownTree(path.join(root, entry), uid, gid);
  }
  chownSync(root, uid, gid);
}

function validateRoots() {
  if (typeof process.geteuid !== "function" || process.geteuid() !== 0) {
    fail("state preparation must run during the root bootstrap phase");
  }
  const home = path.resolve(process.env.OPENCLAW_HOME || "");
  const state = path.resolve(process.env.OPENCLAW_STATE_DIR || "");
  const config = path.resolve(process.env.OPENCLAW_CONFIG_PATH || "");
  const tenantId = process.env.OPENCLAW_TENANT_ID?.trim() || "";
  const uidText = process.env.IM_UID?.trim() || "10000";
  const gidText = process.env.IM_GID?.trim() || "20000";
  if (!home.startsWith("/") || !state.startsWith("/") || !config.startsWith("/")) {
    fail("owner-bound paths are required");
  }
  if (state !== path.join(home, ".openclaw") || config !== path.join(state, "openclaw.json")
      || !/^[0-9a-f]{24}$/.test(tenantId)) {
    fail("paths or tenant ID do not identify one owner-bound Gateway");
  }
  if (!/^[1-9][0-9]{0,9}$/.test(uidText) || !/^[1-9][0-9]{0,9}$/.test(gidText)) {
    fail("runtime UID/GID are invalid");
  }
  const uid = Number(uidText);
  const gid = Number(gidText);
  for (const directory of [home, state]) {
    const info = lstatSync(directory);
    if (!info.isDirectory() || info.isSymbolicLink() || realpathSync(directory) !== directory) {
      fail("Gateway home/state root is not a real directory");
    }
  }
  const stateInfo = lstatSync(state);
  if (stateInfo.uid !== uid) fail("Gateway state root has unexpected ownership");
  return { home, state, config, tenantId, uid, gid };
}

function parseEnabledAgents() {
  let enabled;
  try {
    enabled = JSON.parse(process.env.OPENCLAW_ENABLED_AGENTS?.trim() || '["main"]');
  } catch {
    fail("OPENCLAW_ENABLED_AGENTS is not valid JSON");
  }
  const supported = new Set(["main", ...OPTIONAL_AGENTS]);
  if (!Array.isArray(enabled) || enabled.length < 1 || enabled.length > supported.size
      || enabled.some((agent) => typeof agent !== "string" || !supported.has(agent))
      || new Set(enabled).size !== enabled.length || !enabled.includes("main")) {
    fail("OPENCLAW_ENABLED_AGENTS must contain Main and only unique supported agents");
  }
  return new Set(enabled);
}

function agentHasConfig(entries, agentId) {
  if (!Object.hasOwn(entries, agentId)) return false;
  const entry = entries[agentId];
  if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
    fail(`configured optional agent ${agentId} has an invalid config shape`);
  }
  return Object.keys(entry).length > 0;
}

function archiveDisabledAgent(state, tenantId, agentId) {
  const archiveRoot = path.join(state, "disabled-agents", tenantId, agentId);
  const generationsRoot = path.dirname(archiveRoot);
  const tenantArchiveRoot = path.dirname(generationsRoot);
  mkdirSync(tenantArchiveRoot, { recursive: true, mode: 0o700 });
  for (const directory of [path.join(state, "disabled-agents"), tenantArchiveRoot, generationsRoot, archiveRoot]) {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    const info = lstatSync(directory);
    if (!info.isDirectory() || info.isSymbolicLink() || info.uid !== 0
        || realpathSync(directory) !== directory) {
      fail("optional-agent archive path contains a symlink or non-root directory");
    }
    chmodSync(directory, 0o700);
  }
  const generation = `${String(Date.now()).padStart(13, "0")}-${randomBytes(4).toString("hex")}`;
  const pending = path.join(archiveRoot, `.pending-${generation}`);
  const complete = path.join(archiveRoot, generation);
  mkdirSync(pending, { mode: 0o700 });
  const sources = [
    ["workspace", path.join(state, "sandboxes", agentId)],
    ["agentState", path.join(state, "agents", agentId)],
  ];
  let archivedAny = false;
  try {
    for (const [name, source] of sources) {
      const info = lstatOrNull(source);
      if (!info) continue;
      if (info.isSymbolicLink() || !info.isDirectory() || realpathSync(source) !== source) {
        fail("optional-agent data path is not a real tenant-owned directory");
      }
      inspectTree(state, source);
      cpSync(source, path.join(pending, name), {
        recursive: true,
        dereference: false,
        errorOnExist: true,
        force: false,
        preserveTimestamps: true,
      });
      archivedAny = true;
    }
    if (!archivedAny) {
      rmdirSync(pending);
      return;
    }
    const metadata = path.join(pending, "archive.json");
    writeFileSync(metadata, JSON.stringify({
      version: 1,
      tenantId,
      agentId,
      archivedAt: new Date().toISOString(),
    }) + "\n", { flag: "wx", mode: 0o600 });
    chownSync(metadata, 0, 0);
    chmodSync(pending, 0o700);
    renameSync(pending, complete);
  } catch (error) {
    try {
      const info = lstatSync(pending);
      if (path.dirname(pending) === archiveRoot && path.basename(pending).startsWith(".pending-")
          && info.isDirectory() && !info.isSymbolicLink()) {
        rmSync(pending, { recursive: true, force: false });
      }
    } catch (cleanupError) {
      if (cleanupError?.code !== "ENOENT") throw cleanupError;
    }
    throw error;
  }
}

function restoreDisabledAgent({ state, tenantId, agentId, uid, gid }) {
  const agentRoot = path.join(state, "disabled-agents", tenantId, agentId);
  const rootInfo = lstatOrNull(agentRoot);
  if (!rootInfo) return;
  if (!rootInfo.isDirectory() || rootInfo.isSymbolicLink() || rootInfo.uid !== 0
      || (rootInfo.mode & 0o077) !== 0 || realpathSync(agentRoot) !== agentRoot) {
    fail("optional-agent archive path is not a private root-owned directory");
  }
  const generations = readdirSync(agentRoot)
    .filter((name) => /^[0-9]{13}-[0-9a-f]{8}$/.test(name)).sort().reverse();
  for (const [name, target] of [
    ["workspace", path.join(state, "sandboxes", agentId)],
    ["agentState", path.join(state, "agents", agentId)],
  ]) {
    const targetInfo = lstatOrNull(target);
    if (targetInfo) {
      if (!targetInfo.isDirectory() || targetInfo.isSymbolicLink() || realpathSync(target) !== target) {
        fail("optional-agent restore target is not a real tenant directory");
      }
      if (readdirSync(target).length > 0) continue;
      rmdirSync(target);
    }
    let source = null;
    for (const generation of generations) {
      const archive = path.join(agentRoot, generation);
      const archiveInfo = lstatSync(archive);
      const metadataPath = path.join(archive, "archive.json");
      const metadataInfo = lstatSync(metadataPath);
      if (!archiveInfo.isDirectory() || archiveInfo.isSymbolicLink() || archiveInfo.uid !== 0
          || (archiveInfo.mode & 0o077) !== 0 || realpathSync(archive) !== archive
          || !metadataInfo.isFile() || metadataInfo.isSymbolicLink() || metadataInfo.uid !== 0
          || (metadataInfo.mode & 0o077) !== 0) {
        fail("optional-agent archive generation is not a private root-owned directory");
      }
      const metadata = JSON.parse(readFileSync(metadataPath, "utf8"));
      if (metadata?.version !== 1 || metadata.tenantId !== tenantId || metadata.agentId !== agentId) {
        fail("optional-agent archive owner binding does not match this Gateway");
      }
      const candidate = path.join(archive, name);
      if (lstatOrNull(candidate)) {
        inspectTree(archive, candidate);
        source = candidate;
        break;
      }
    }
    if (!source) continue;
    const parent = path.dirname(target);
    const parentInfo = lstatOrNull(parent);
    if (!parentInfo) {
      mkdirSync(parent, { mode: 0o700 });
      chownSync(parent, uid, gid);
      chmodSync(parent, 0o700);
    } else if (!parentInfo.isDirectory() || parentInfo.isSymbolicLink() || realpathSync(parent) !== parent) {
      fail("optional-agent restore parent is not a real tenant directory");
    }
    const pending = `${target}.restore-${randomBytes(4).toString("hex")}`;
    cpSync(source, pending, { recursive: true, dereference: false, errorOnExist: true, force: false });
    inspectTree(state, pending);
    chownTree(pending, uid, gid);
    renameSync(pending, target);
  }
}

function main() {
  const roots = validateRoots();
  const enabled = parseEnabledAgents();
  const configInfo = lstatOrNull(roots.config);
  let entries = {};
  if (configInfo) {
    if (!configInfo.isFile() || configInfo.isSymbolicLink() || configInfo.nlink !== 1 || configInfo.uid !== roots.uid) {
      fail("Gateway config is not a regular owner-owned file");
    }
    const config = JSON.parse(readFileSync(roots.config, "utf8"));
    entries = config?.agents?.entries ?? {};
    if (entries === null || typeof entries !== "object" || Array.isArray(entries)) {
      fail("Gateway agent roster has an invalid config shape");
    }
  }
  for (const agentId of OPTIONAL_AGENTS) {
    if (enabled.has(agentId)) {
      restoreDisabledAgent({ ...roots, agentId });
    } else if (agentHasConfig(entries, agentId)) {
      archiveDisabledAgent(roots.state, roots.tenantId, agentId);
    }
  }
}

main();
