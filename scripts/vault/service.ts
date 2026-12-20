// oxlint-disable effecttsgo/node-builtin-import, t3code/no-global-process-runtime -- The self-hosted Vault service runs with Node alone.
import * as NodeCrypto from "node:crypto";
import * as NodeChildProcess from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeHttp from "node:http";
import * as NodePath from "node:path";
import * as NodeSqlite from "node:sqlite";
import * as NodeTimers from "node:timers";
import { renderMatrix, tiers, type Tier } from "./matrix.ts";

type Tool = { path: string; cwd: string; secretVariables: string[] };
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
  nonce: string;
  machine: string;
  thread: string;
  tool: string;
  keys: string[];
  grant: string;
  fingerprint: string;
  requestFingerprint: string;
  expires: number;
};
type Receipt = {
  fingerprint: string;
  request_fingerprint: string | null;
  status: string;
  code: number | null;
};
type Execution =
  | { status: "completed"; exitCode: number }
  | { status: "failed_to_start" | "outcome_unknown" };

const digest = (value: string) => NodeCrypto.createHash("sha256").update(value).digest("hex");
const hexDigest = /^[0-9a-f]{64}$/;
const tokenFormat = /^[A-Za-z0-9_-]{32,128}$/;
const maxBody = 192 * 1024;
const requestLifetime = 5 * 60 * 1000;
const grantLifetime = 8 * 60 * 60 * 1000;
const name = (value: unknown): value is string =>
  typeof value === "string" &&
  value === value.trim() &&
  value.length <= 200 &&
  /^[A-Za-z0-9_./ -]+$/.test(value);
const identifier = (value: unknown, max: number): value is string =>
  typeof value === "string" &&
  value.length > 0 &&
  value.length <= max &&
  value === value.trim() &&
  value.isWellFormed() &&
  !/[\p{Cc}\p{Bidi_Control}]/u.test(value);
const variable = (path: string) => path.slice(path.lastIndexOf("/") + 1);
const variableName = /^[A-Za-z_][A-Za-z0-9_]*$/;
const runtimeVariable =
  /^(?:PATH$|HOME$|LD_|DYLD_|GLIBC_TUNABLES$|GCONV_PATH$|BASH_ENV$|ENV$|NODE_OPTIONS$|NODE_PATH$)/i;

export function initRunsVault(
  initArgs: readonly string[],
  initDirectory: string,
  vaultArgs: readonly string[],
  scriptIndex: number,
) {
  if (initArgs[1] !== "--") return false;
  const command = initArgs.slice(2);
  return (
    command.length === vaultArgs.length &&
    command.every((arg, index) =>
      index === scriptIndex
        ? NodePath.resolve(initDirectory, arg) === vaultArgs[index]
        : arg === vaultArgs[index],
    )
  );
}

function hasVaultSupervisor() {
  if (process.platform !== "linux" || process.ppid !== 1) return false;
  try {
    const init = NodeFS.readFileSync("/proc/1/comm", "utf8").trim();
    if (!["catatonit", "podman-init", "tini", "docker-init"].includes(init)) return false;
    // PID 1 can also adopt processes it did not launch. Check its main command.
    const initArgs = NodeFS.readFileSync("/proc/1/cmdline", "utf8").split("\0").slice(0, -1);
    const initDirectory = NodeFS.readlinkSync("/proc/1/cwd");
    return initRunsVault(
      initArgs,
      initDirectory,
      [process.argv0, ...process.execArgv, ...process.argv.slice(1)],
      process.execArgv.length + 1,
    );
  } catch {
    return false;
  }
}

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
  if (typeof config.adminDigest !== "string" || !hexDigest.test(config.adminDigest)) {
    throw new Error("Vault admin digest is invalid.");
  }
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
      !variableName.test(variable(id)) ||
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
    if (
      !name(id) ||
      !NodePath.isAbsolute(tool.path) ||
      !NodePath.isAbsolute(tool.cwd) ||
      !Array.isArray(tool.secretVariables) ||
      tool.secretVariables.length > 256 ||
      tool.secretVariables.some(
        (key) => typeof key !== "string" || !variableName.test(key) || runtimeVariable.test(key),
      )
    ) {
      throw new Error("Vault tools require absolute paths and an allowed secret variable list.");
    }
  }
  return { machines, tools, items, sets };
}

async function body(request: NodeHttp.IncomingMessage) {
  let length = 0;
  const chunks: Buffer[] = [];
  try {
    for await (const chunk of request) {
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      length += bytes.length;
      if (length > maxBody) return;
      chunks.push(bytes);
    }
  } catch {
    return;
  }
  return Buffer.concat(chunks).toString("utf8");
}

function json(response: NodeHttp.ServerResponse, value: object, code = 200) {
  response.writeHead(code, { "content-type": "application/json; charset=utf-8" });
  response.end(JSON.stringify(value));
}

function execute(tool: Tool, args: string[], env: Record<string, string>) {
  return new Promise<Execution>((resolve) => {
    let child: NodeChildProcess.ChildProcess;
    try {
      child = NodeChildProcess.spawn(tool.path, args, {
        shell: false,
        cwd: tool.cwd,
        env,
        stdio: "ignore",
        detached: true,
      });
    } catch {
      resolve({ status: "failed_to_start" });
      return;
    }
    // ponytail: a POSIX process group covers ordinary descendants. Use an isolated
    // worker scope for tools that create independent sessions.
    const stop = () => {
      if (child.pid === undefined) return true;
      try {
        process.kill(-child.pid, "SIGKILL");
        return true;
      } catch (cause) {
        return (cause as NodeJS.ErrnoException).code === "ESRCH";
      }
    };
    // oxlint-disable-next-line effecttsgo/global-timers -- The standalone runner has no Effect runtime.
    const timeout = NodeTimers.setTimeout(stop, 10_000);
    child.on("error", () => {
      if (child.pid === undefined) {
        NodeTimers.clearTimeout(timeout);
        resolve({ status: "failed_to_start" });
      }
    });
    child.once("close", (code) => {
      NodeTimers.clearTimeout(timeout);
      const stopped = stop();
      resolve(
        code === null || !stopped
          ? { status: "outcome_unknown" }
          : { status: "completed", exitCode: code },
      );
    });
  });
}

function full(cache: ReadonlyMap<string, Run>, machine: string, perMachine: number) {
  if (cache.size >= 256) return true;
  let count = 0;
  for (const entry of cache.values()) {
    if (entry.machine === machine && ++count >= perMachine) return true;
  }
  return false;
}

export function createVault(config: Config, db: NodeSqlite.DatabaseSync) {
  if (process.platform === "win32") throw new Error("Vault requires POSIX process groups.");
  const { machines, tools, items, sets } = validatedConfig(config);
  const origin = configOrigin(config.origin);
  db.exec(`
    CREATE TABLE IF NOT EXISTS machine_tiers (machine TEXT PRIMARY KEY, tier TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS receipts (
      id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, status TEXT NOT NULL, code INTEGER,
      machine TEXT, request_fingerprint TEXT
    );
  `);
  const receiptColumns = new Set(
    db
      .prepare("PRAGMA table_info(receipts)")
      .all()
      .map((column) => column.name),
  );
  if (!receiptColumns.has("machine")) db.exec("ALTER TABLE receipts ADD COLUMN machine TEXT");
  if (!receiptColumns.has("request_fingerprint")) {
    db.exec("ALTER TABLE receipts ADD COLUMN request_fingerprint TEXT");
  }
  db.exec("CREATE INDEX IF NOT EXISTS receipts_machine ON receipts(machine)");
  const tierAt = db.prepare("SELECT tier FROM machine_tiers WHERE machine = ?");
  const getReceipt = db.prepare(
    "SELECT fingerprint,request_fingerprint,status,code FROM receipts WHERE id = ?",
  );
  // Keep all prior claims. Both ceilings apply in the same statement as the new claim.
  const putReceipt = db.prepare(
    `INSERT INTO receipts(id,fingerprint,request_fingerprint,status,machine)
     SELECT ?,?,?,?,?
     WHERE (SELECT COUNT(*) FROM receipts WHERE machine = ?) < 4096
       AND (SELECT COUNT(*) FROM receipts) < 65536`,
  );
  const updateReceipt = db.prepare("UPDATE receipts SET status = ?, code = ? WHERE id = ?");
  const pending = new Map<string, Run>();
  const grants = new Map<string, Run>();
  const running = new Map<string, number>();
  let runningTotal = 0;
  const tier = (id: string) => (tierAt.get(id)?.tier ?? "ask") as Tier;

  function prune() {
    const now = performance.now();
    for (const cache of [pending, grants]) {
      for (const [id, entry] of cache) if (entry.expires <= now) cache.delete(id);
    }
  }

  async function run(machine: string, input: unknown, response: NodeHttp.ServerResponse) {
    prune();
    const access = tier(machine);
    const denied = () => json(response, { status: "denied" });
    if (access !== "ask" && access !== "auto") return denied();
    if (input === null || typeof input !== "object") return denied();
    const { tool, keys, set, args, requestId, threadId } = input as Record<string, unknown>;
    if (
      !name(tool) ||
      !identifier(threadId, 4096) ||
      !identifier(requestId, 128) ||
      (keys === undefined) === (set === undefined) ||
      !Array.isArray(args) ||
      args.length > 24 ||
      args.some((arg) => typeof arg !== "string" || arg.includes("\0") || arg.length > 1024)
    ) {
      return denied();
    }
    const id = digest(JSON.stringify([machine, threadId, requestId]));
    const receipt = getReceipt.get(id) as Receipt | undefined;
    let selector: string | string[];
    let canonical: string[] | undefined;
    if (set === undefined) {
      if (
        !Array.isArray(keys) ||
        keys.length < 1 ||
        keys.length > 32 ||
        !keys.every(name) ||
        new Set(keys.map(variable)).size !== keys.length
      ) {
        return denied();
      }
      selector = canonical = keys.toSorted();
    } else {
      if (!name(set)) return denied();
      selector = set;
      canonical = sets.get(set)?.toSorted();
    }
    const requestFingerprint = digest(JSON.stringify([tool, selector, args]));
    const grant = canonical && digest(JSON.stringify([machine, threadId, tool, canonical]));
    const fingerprint = grant && digest(JSON.stringify([grant, args]));
    if (receipt !== undefined) {
      if (
        receipt.request_fingerprint === requestFingerprint ||
        receipt.fingerprint === fingerprint
      ) {
        return json(response, {
          status: receipt.status,
          ...(receipt.code === null ? {} : { exitCode: receipt.code }),
        });
      }
      if (receipt.request_fingerprint === null && typeof selector === "string") {
        return json(response, { status: "outcome_unknown" });
      }
      return denied();
    }

    const approved = tools.get(tool);
    if (
      approved === undefined ||
      canonical === undefined ||
      grant === undefined ||
      fingerprint === undefined ||
      !canonical.every((key) => items.has(key) && approved.secretVariables.includes(variable(key)))
    )
      return denied();

    const request = pending.get(id);
    if (request !== undefined && request.fingerprint !== fingerprint) return denied();
    if (access === "ask" && !grants.has(grant)) {
      if (request === undefined) {
        if (full(pending, machine, 16)) return json(response, { status: "busy" });
        pending.set(id, {
          id,
          nonce: NodeCrypto.randomBytes(16).toString("hex"),
          machine,
          thread: threadId,
          tool,
          keys: canonical,
          fingerprint,
          requestFingerprint,
          grant,
          expires: performance.now() + requestLifetime,
        });
      }
      return json(response, { status: "approval_required" });
    }
    const active = running.get(machine) ?? 0;
    if (active >= 2 || runningTotal >= 8) return json(response, { status: "busy" });
    const env = Object.fromEntries(canonical.map((key) => [variable(key), items.get(key)!]));
    env.PATH = "/usr/bin:/bin";
    // Commit the claim before spawn. A crash leaves outcome_unknown for every future replay.
    if (
      putReceipt.run(id, fingerprint, requestFingerprint, "outcome_unknown", machine, machine)
        .changes === 0
    ) {
      return json(response, { status: "capacity_exhausted" });
    }
    pending.delete(id);
    runningTotal += 1;
    running.set(machine, active + 1);
    try {
      const result = await execute(approved, args, env);
      updateReceipt.run(result.status, "exitCode" in result ? result.exitCode : null, id);
      return json(response, result);
    } finally {
      runningTotal -= 1;
      const remaining = (running.get(machine) ?? 1) - 1;
      if (remaining === 0) running.delete(machine);
      else running.set(machine, remaining);
    }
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
          const payload = await body(request);
          if (payload === undefined) return json(response, { status: "denied" }, 400);
          let input: unknown;
          try {
            input = JSON.parse(payload);
          } catch {
            return json(response, { status: "denied" }, 400);
          }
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
          prune();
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
        const payload = await body(request);
        if (payload === undefined) return json(response, { status: "denied" }, 400);
        const params = new URLSearchParams(payload);
        prune();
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
          const nonce = params.get("nonce");
          const entry = [...pending.values()].find((run) => run.nonce === nonce);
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
            if (full(grants, entry.machine, 32)) return json(response, { status: "busy" }, 409);
            grants.set(entry.grant, { ...entry, expires: performance.now() + grantLifetime });
          } else {
            if (
              putReceipt.run(
                entry.id,
                entry.fingerprint,
                entry.requestFingerprint,
                "denied",
                entry.machine,
                entry.machine,
              ).changes === 0
            ) {
              return json(response, { status: "capacity_exhausted" }, 409);
            }
            pending.delete(entry.id);
          }
        } else {
          return json(response, { status: "denied" }, 405);
        }
        response.writeHead(303, { location: "/" }).end();
      };
      void handle().catch(() => {
        if (response.headersSent) response.destroy();
        else json(response, { status: "outcome_unknown" }, 500);
      });
    },
  );
}

if (import.meta.main) {
  // ponytail: the operator provisions an encrypted inventory file. Interactive imports belong in the next slice.
  const [action, path, otherPath, portString] = process.argv.slice(2);
  if (action === "serve" && !hasVaultSupervisor()) {
    process.stderr.write(
      "Run Vault as the main command of a container init in a private Linux PID namespace.\n",
    );
    process.exit(1);
  }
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
