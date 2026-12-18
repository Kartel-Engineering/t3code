// oxlint-disable effecttsgo/node-builtin-import -- The self-hosted Vault service runs with Node alone.
import * as NodeCrypto from "node:crypto";
import * as NodeChildProcess from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeHttp from "node:http";
import * as NodePath from "node:path";
import * as NodeSqlite from "node:sqlite";
import * as NodeTimers from "node:timers";
import { renderMatrix, tiers, type Tier } from "./matrix.ts";

type Tool = { path: string; cwd: string };
type Config = {
  origin: string;
  adminDigest: string;
  machines: Record<string, string>;
  tools: Record<string, Tool>;
  items: Record<string, string>;
  sets: Record<string, string[]>;
};
type Run = {
  id: string;
  machine: string;
  thread: string;
  tool: string;
  keys: string[];
  grant: string;
  fingerprint: string;
  expires: number;
};
type Receipt = { fingerprint: string; status: string; code: number | null };

const digest = (value: string) => NodeCrypto.createHash("sha256").update(value).digest("hex");
const hexDigest = /^[0-9a-f]{64}$/;
const tokenFormat = /^[A-Za-z0-9_-]{32,128}$/;
const maxBody = 32 * 1024;
const requestLifetime = 5 * 60 * 1000;
const grantLifetime = 8 * 60 * 60 * 1000;
const name = (value: unknown): value is string =>
  typeof value === "string" && value.length <= 200 && /^[A-Za-z0-9_./ -]+$/.test(value);
const variable = (path: string) => path.slice(path.lastIndexOf("/") + 1);

function privateFile(path: string) {
  const fd = NodeFS.openSync(
    path,
    NodeFS.constants.O_RDONLY | NodeFS.constants.O_NOFOLLOW | NodeFS.constants.O_NONBLOCK,
  );
  try {
    const stat = NodeFS.fstatSync(fd);
    if (!stat.isFile() || (stat.mode & 0o077) !== 0 || stat.size > 2 * 1024 * 1024) {
      throw new Error("Vault input must be a private, regular file under 2 MiB.");
    }
    return NodeFS.readFileSync(fd);
  } finally {
    NodeFS.closeSync(fd);
  }
}

export function seal(plaintext: Buffer, key: Buffer) {
  const iv = NodeCrypto.randomBytes(12);
  const cipher = NodeCrypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), encrypted]);
}

function unseal(blob: Buffer, key: Buffer) {
  const cipher = NodeCrypto.createDecipheriv("aes-256-gcm", key, blob.subarray(0, 12));
  cipher.setAuthTag(blob.subarray(12, 28));
  return Buffer.concat([cipher.update(blob.subarray(28)), cipher.final()]);
}

function configOrigin(value: string) {
  const url = new URL(value);
  if (
    url.origin !== value ||
    (url.protocol !== "https:" && !(url.protocol === "http:" && url.hostname === "127.0.0.1"))
  ) {
    throw new Error("Set an HTTPS origin or a loopback HTTP origin.");
  }
  return url.origin;
}

function validatedConfig(config: Config) {
  configOrigin(config.origin);
  if (!hexDigest.test(config.adminDigest)) throw new Error("Vault admin digest is invalid.");
  const machines = new Map(Object.entries(config.machines));
  const tools = new Map(Object.entries(config.tools));
  const items = new Map(Object.entries(config.items));
  const sets = new Map(Object.entries(config.sets));
  if (machines.size > 256 || items.size > 256 || sets.size > 256 || tools.size > 256) {
    throw new Error("This Vault supports up to 256 records per kind.");
  }
  for (const [id, label] of machines) {
    if (!hexDigest.test(id) || id === config.adminDigest || !name(label)) {
      throw new Error("Vault machine configuration is invalid.");
    }
  }
  for (const [id, value] of items) {
    if (
      !name(id) ||
      !/^[A-Za-z_][A-Za-z0-9_]*$/.test(variable(id)) ||
      typeof value !== "string" ||
      value.includes("\0") ||
      value.length > 16_384
    ) {
      throw new Error("Vault item configuration is invalid.");
    }
  }
  for (const [id, keys] of sets) {
    if (
      !name(id) ||
      !Array.isArray(keys) ||
      keys.length < 1 ||
      keys.length > 32 ||
      keys.some((key) => !items.has(key)) ||
      new Set(keys.map(variable)).size !== keys.length
    ) {
      throw new Error("Vault set configuration is invalid.");
    }
  }
  for (const [id, tool] of tools) {
    if (!name(id) || !NodePath.isAbsolute(tool.path) || !NodePath.isAbsolute(tool.cwd)) {
      throw new Error("Vault tools require absolute executable and working directory paths.");
    }
  }
  return { machines, tools, items, sets };
}

async function body(request: NodeHttp.IncomingMessage) {
  let length = 0;
  const chunks: Buffer[] = [];
  for await (const chunk of request) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    length += bytes.length;
    if (length > maxBody) throw new Error("Vault request body exceeded its limit.");
    chunks.push(bytes);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function json(response: NodeHttp.ServerResponse, value: object, code = 200) {
  response.writeHead(code, { "content-type": "application/json; charset=utf-8" });
  response.end(JSON.stringify(value));
}

function execute(tool: Tool, args: string[], env: Record<string, string>) {
  return new Promise<number | null>((resolve) => {
    const child = NodeChildProcess.spawn(tool.path, args, {
      shell: false,
      cwd: tool.cwd,
      env,
      stdio: "ignore",
      windowsHide: true,
    });
    // oxlint-disable-next-line effecttsgo/global-timers -- The standalone runner has no Effect runtime.
    const timeout = NodeTimers.setTimeout(() => child.kill("SIGKILL"), 10_000);
    child.once("error", () => resolve(null));
    child.once("close", (code) => {
      NodeTimers.clearTimeout(timeout);
      resolve(code);
    });
  });
}

export function createVault(config: Config, db: NodeSqlite.DatabaseSync) {
  const { machines, tools, items, sets } = validatedConfig(config);
  const origin = configOrigin(config.origin);
  db.exec(`
    CREATE TABLE IF NOT EXISTS machine_tiers (machine TEXT PRIMARY KEY, tier TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS receipts (
      id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, status TEXT NOT NULL, code INTEGER
    );
  `);
  const tierAt = db.prepare("SELECT tier FROM machine_tiers WHERE machine = ?");
  const getReceipt = db.prepare("SELECT fingerprint,status,code FROM receipts WHERE id = ?");
  const putReceipt = db.prepare(
    "INSERT INTO receipts(id,fingerprint,status,code) VALUES(?,?,?,NULL)",
  );
  const updateReceipt = db.prepare("UPDATE receipts SET status = ?, code = ? WHERE id = ?");
  const pending = new Map<string, Run>();
  const grants = new Map<string, Run>();
  const tier = (id: string) => (tierAt.get(id)?.tier ?? "ask") as Tier;

  function prune() {
    const now = performance.now();
    for (const cache of [pending, grants]) {
      for (const [id, entry] of cache) if (entry.expires <= now) cache.delete(id);
    }
  }

  async function run(machine: string, input: unknown, response: NodeHttp.ServerResponse) {
    const access = tier(machine);
    const denied = () => json(response, { status: "denied" });
    if (access !== "ask" && access !== "auto") return denied();
    if (input === null || typeof input !== "object") return denied();
    const { tool, keys, set, args, requestId, threadId } = input as Record<string, unknown>;
    if (
      !name(tool) ||
      !name(threadId) ||
      !name(requestId) ||
      (keys === undefined) === (set === undefined) ||
      !Array.isArray(args) ||
      args.length > 24 ||
      args.some((arg) => typeof arg !== "string" || arg.includes("\0") || arg.length > 1024)
    ) {
      return denied();
    }
    const approved = tools.get(tool);
    const selected = set === undefined ? keys : name(set) ? sets.get(set) : undefined;
    if (
      approved === undefined ||
      !Array.isArray(selected) ||
      selected.length < 1 ||
      selected.length > 32 ||
      !selected.every((key): key is string => name(key) && items.has(key)) ||
      new Set(selected.map(variable)).size !== selected.length
    )
      return denied();

    const canonical = selected.toSorted();
    const id = digest(JSON.stringify([machine, threadId, requestId]));
    const grant = digest(JSON.stringify([machine, threadId, tool, canonical]));
    const fingerprint = digest(JSON.stringify([grant, args]));
    const receipt = getReceipt.get(id) as Receipt | undefined;
    if (receipt !== undefined) {
      if (receipt.fingerprint !== fingerprint) return denied();
      return json(response, {
        status: receipt.status,
        ...(receipt.code === null ? {} : { exitCode: receipt.code }),
      });
    }

    const entry = {
      id,
      machine,
      thread: threadId,
      tool,
      keys: canonical,
      fingerprint,
      grant,
      expires: performance.now() + requestLifetime,
    };
    const request = pending.get(id);
    if (request !== undefined && request.fingerprint !== fingerprint) return denied();
    if (access === "ask" && !grants.has(grant)) {
      if (pending.size >= 256 && request === undefined) return denied();
      pending.set(id, request ?? entry);
      return json(response, { status: "approval_required" });
    }
    pending.delete(id);
    // Commit the claim before spawn. A crash leaves outcome_unknown for every future replay.
    putReceipt.run(id, fingerprint, "outcome_unknown");
    const env = Object.fromEntries(canonical.map((key) => [variable(key), items.get(key)!]));
    const code = await execute(approved, args, env);
    const status = code === null ? "outcome_unknown" : "completed";
    updateReceipt.run(status, code, id);
    return json(response, { status, ...(code === null ? {} : { exitCode: code }) });
  }

  return NodeHttp.createServer(
    { requestTimeout: 15_000, headersTimeout: 5_000 },
    (request, response) => {
      response.setHeader("cache-control", "no-store");
      response.setHeader("x-content-type-options", "nosniff");
      response.setHeader(
        "content-security-policy",
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
      );
      const handle = async () => {
        prune();
        const credential = request.headers.authorization ?? "";
        if (request.url === "/v1/list" || request.url === "/v1/run") {
          const token = credential.startsWith("Bearer ") ? credential.slice(7) : "";
          const machine = tokenFormat.test(token) ? digest(token) : "";
          if (
            request.method !== "POST" ||
            !machines.has(machine) ||
            request.headers.origin !== undefined
          ) {
            return json(response, { status: "denied" }, 403);
          }
          if (
            tier(machine) === "blocked" ||
            (request.url === "/v1/run" && tier(machine) === "names")
          ) {
            return json(response, { status: "denied" });
          }
          const input: unknown = JSON.parse(await body(request));
          if (request.url === "/v1/run") return run(machine, input, response);
          const query =
            input !== null && typeof input === "object" && "query" in input ? input.query : "";
          if (typeof query !== "string" || query.length > 200 || tier(machine) === "blocked") {
            return json(response, { status: "denied" });
          }
          const matches = (key: string) => key.toLowerCase().includes(query.toLowerCase());
          return json(response, {
            status: "ok",
            keys: [...items.keys()].filter(matches),
            sets: [...sets.keys()].filter(matches),
          });
        }

        if (request.url !== "/" && request.url !== "/tier" && request.url !== "/approval") {
          return json(response, { status: "denied" }, 404);
        }
        const password = credential.startsWith("Basic ")
          ? Buffer.from(credential.slice(6), "base64").toString("utf8")
          : "";
        const authenticated =
          password.startsWith("vault:") &&
          tokenFormat.test(password.slice(6)) &&
          NodeCrypto.timingSafeEqual(
            Buffer.from(digest(password.slice(6))),
            Buffer.from(config.adminDigest),
          );
        if (!authenticated) {
          response.setHeader("www-authenticate", 'Basic realm="Vault", charset="UTF-8"');
          return json(response, { status: "denied" }, 401);
        }
        if (request.method === "GET" && request.url === "/") {
          response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
          return response.end(
            renderMatrix(
              [...machines].map(([id, label]) => ({ id, label, tier: tier(id) })),
              [...pending.values()]
                .filter((entry) => !grants.has(entry.grant))
                .map((entry) => ({ ...entry, label: machines.get(entry.machine)! })),
            ),
          );
        }
        if (request.method !== "POST" || request.headers.origin !== origin) {
          return json(response, { status: "denied" }, 403);
        }
        const params = new URLSearchParams(await body(request));
        if (request.url === "/tier") {
          const machine = params.get("machine") ?? "";
          const next = params.get("tier") ?? "";
          if (!machines.has(machine) || !Object.hasOwn(tiers, next))
            return json(response, { status: "denied" }, 400);
          if (tier(machine) !== next) {
            db.prepare(
              "INSERT INTO machine_tiers VALUES(?,?) ON CONFLICT(machine) DO UPDATE SET tier=excluded.tier",
            ).run(machine, next);
            for (const cache of [pending, grants]) {
              for (const [id, entry] of cache) if (entry.machine === machine) cache.delete(id);
            }
          }
        } else if (request.url === "/approval") {
          const id = params.get("id") ?? "";
          const entry = pending.get(id);
          const answer = params.get("answer");
          if (
            entry === undefined ||
            grants.has(entry.grant) ||
            tier(entry.machine) !== "ask" ||
            entry.expires <= performance.now() ||
            (answer !== "allow" && answer !== "deny")
          ) {
            return json(response, { status: "denied" }, 409);
          }
          if (answer === "allow") {
            if (grants.size >= 256 && !grants.has(entry.grant))
              return json(response, { status: "denied" }, 409);
            grants.set(entry.grant, { ...entry, expires: performance.now() + grantLifetime });
          } else {
            pending.delete(id);
            putReceipt.run(id, entry.fingerprint, "denied");
          }
        } else {
          return json(response, { status: "denied" }, 405);
        }
        response.writeHead(303, { location: "/" }).end();
      };
      void handle().catch(() => {
        if (response.headersSent) response.destroy();
        else json(response, { status: "denied" }, 400);
      });
    },
  );
}

if (import.meta.main) {
  // ponytail: the operator provisions an encrypted inventory file. Interactive imports belong in the next slice.
  const [action, path, otherPath, portString] = process.argv.slice(2);
  try {
    if (path === undefined || otherPath === undefined || process.env.VAULT_KEY_FILE === undefined)
      throw new Error();
    const key = privateFile(process.env.VAULT_KEY_FILE);
    if (key.length !== 32) throw new Error();
    if (action === "seal") {
      const plaintext = privateFile(path);
      validatedConfig(JSON.parse(plaintext.toString("utf8")) as Config);
      NodeFS.writeFileSync(otherPath, seal(plaintext, key), { mode: 0o600, flag: "wx" });
    } else if (action === "serve") {
      const port = Number(portString);
      if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error();
      process.umask(0o077);
      const config = JSON.parse(unseal(privateFile(path), key).toString("utf8")) as Config;
      const server = createVault(config, new NodeSqlite.DatabaseSync(otherPath));
      server.on("error", () => {
        process.stderr.write("Vault could not start.\n");
        process.exitCode = 1;
      });
      server.listen(port, "127.0.0.1");
    } else throw new Error();
  } catch {
    process.stderr.write("Vault could not load its private configuration or state.\n");
    process.exitCode = 1;
  }
}
