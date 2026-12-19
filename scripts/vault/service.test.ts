// oxlint-disable effecttsgo/node-builtin-import, effecttsgo/global-fetch -- Test the standalone Node service over real HTTP.
import * as NodeAssert from "node:assert/strict";
import * as NodeChildProcess from "node:child_process";
import * as NodeCrypto from "node:crypto";
import * as NodeFSP from "node:fs/promises";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import * as NodeSqlite from "node:sqlite";
import { test } from "vite-plus/test";
import { createVault, initRunsVault, seal } from "./service.ts";

test("accepts the init's Vault command and rejects a different main command", () => {
  const service = NodePath.resolve("vault/service.ts");
  const args = [
    "node",
    "--no-warnings",
    service,
    "serve",
    "/private/inventory",
    "/private/db",
    "8710",
  ];
  const initCommand = [
    "/run/podman-init",
    "--",
    "node",
    "--no-warnings",
    "vault/service.ts",
    ...args.slice(3),
  ];
  NodeAssert.equal(initRunsVault(initCommand, process.cwd(), args, 2), true);
  NodeAssert.equal(
    initRunsVault(["/run/podman-init", "--", "sh", "-c", "wait"], process.cwd(), args, 2),
    false,
  );
  NodeAssert.equal(
    initRunsVault(["/run/podman-init", "-P", ...initCommand.slice(1)], process.cwd(), args, 2),
    false,
  );
  NodeAssert.equal(
    initRunsVault([...initCommand.slice(0, -1), "8711"], process.cwd(), args, 2),
    false,
  );
});

test("matrix policy, approval scope, and durable request claims", async () => {
  const unsupervised = NodeChildProcess.spawnSync(
    process.execPath,
    [NodePath.join(import.meta.dirname, "service.ts"), "serve"],
    { encoding: "utf8", env: {} },
  );
  NodeAssert.equal(unsupervised.status, 1);
  NodeAssert.match(unsupervised.stderr, /container init in a private Linux PID namespace/);
  const testHome = await NodeFSP.mkdtemp(NodePath.join(NodeOS.tmpdir(), "vault-test-"));
  const state = NodePath.join(testHome, "state.sqlite");
  let db = new NodeSqlite.DatabaseSync(state);
  db.exec(
    "CREATE TABLE receipts (id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, status TEXT NOT NULL, code INTEGER)",
  );
  const digest = (value: string) => NodeCrypto.createHash("sha256").update(value).digest("hex");
  const machine = "studio-mac-fixture".repeat(2);
  const otherMachine = "deploy-vps-fixture".repeat(2);
  const admin = "vault-admin-fixture".repeat(2);
  const machineId = digest(machine);
  const marker = "synthetic-credential";
  const origin = "http://127.0.0.1";
  const config = {
    origin,
    adminDigest: digest(admin),
    machines: { [digest(machine)]: "Studio Mac", [digest(otherMachine)]: "Deploy VPS" },
    tools: {
      verify: { path: process.execPath, cwd: testHome, secretVariables: ["SITE_TOKEN"] },
      missing: {
        path: NodePath.join(testHome, "missing"),
        cwd: testHome,
        secretVariables: ["SITE_TOKEN"],
      },
    },
    items: { "Website/Production/SITE_TOKEN": marker, OTHER_TOKEN: "synthetic-other" },
    sets: { Production: ["Website/Production/SITE_TOKEN"] },
  };
  const configBlob = seal(Buffer.from(JSON.stringify(config)), NodeCrypto.randomBytes(32));
  NodeAssert.equal(configBlob.includes(marker), false);
  const run = {
    requestId: "run:deploy",
    threadId: "thread:delegated-task:example%3Afixture",
    tool: "verify",
    set: "Production",
    args: [
      "-e",
      'require("node:fs").appendFileSync("runs", process.env.SITE_TOKEN + String.fromCharCode(10))',
    ],
  };
  const legacy = { ...run, requestId: "run:legacy" };
  const legacyKeys = config.sets.Production;
  const legacyGrant = digest(JSON.stringify([machineId, legacy.threadId, legacy.tool, legacyKeys]));
  db.prepare(
    "INSERT INTO receipts(id, fingerprint, status, code) VALUES (?, ?, 'completed', 7)",
  ).run(
    digest(JSON.stringify([machineId, legacy.threadId, legacy.requestId])),
    digest(JSON.stringify([legacyGrant, legacy.args])),
  );
  let server = createVault(config, db);
  const start = async () => {
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject).listen(0, "127.0.0.1", resolve);
    });
    const address = server.address();
    if (address === null || typeof address === "string") throw new Error("No test listener");
    return `${origin}:${address.port}`;
  };
  const close = () =>
    new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections();
    });
  const adminHeaders = {
    authorization: "Basic " + Buffer.from("vault:" + admin).toString("base64"),
    origin,
  };
  const target = NodePath.join(testHome, "runs");
  let url = await start();
  const agent = (path: string, payload: unknown, token = machine) =>
    fetch(url + path, {
      method: "POST",
      headers: { authorization: "Bearer " + token },
      body: JSON.stringify(payload),
    });
  const adminPost = (path: string, payload: Record<string, string>, postOrigin = origin) =>
    fetch(url + path, {
      method: "POST",
      headers: { ...adminHeaders, origin: postOrigin },
      body: new URLSearchParams(payload),
      redirect: "manual",
    });
  const matrix = async () => (await fetch(url, { headers: adminHeaders })).text();
  const approvalNonce = async () => {
    const nonce = (await matrix()).match(/name="nonce" value="([a-f0-9]+)"/)?.[1];
    if (nonce === undefined) throw new Error("No request card");
    return nonce;
  };
  try {
    NodeAssert.equal((await agent("/v1/list", {}, "invalid")).status, 403);
    NodeAssert.match(await matrix(), /Machine access matrix/);
    const list = await (await agent("/v1/list", {})).text();
    NodeAssert.equal(list.includes(marker), false);
    NodeAssert.match(list, /Website\/Production\/SITE_TOKEN/);
    const stale = { ...run, requestId: "run:stale" };
    NodeAssert.deepEqual(await (await agent("/v1/run", stale)).json(), {
      status: "approval_required",
    });
    const staleNonce = await approvalNonce();
    NodeAssert.equal((await adminPost("/tier", { machine: machineId, tier: "names" })).status, 303);
    NodeAssert.equal((await adminPost("/tier", { machine: machineId, tier: "ask" })).status, 303);
    const replacement = { ...stale, tool: "missing" };
    NodeAssert.deepEqual(await (await agent("/v1/run", replacement)).json(), {
      status: "approval_required",
    });
    NodeAssert.equal(
      (await adminPost("/approval", { nonce: staleNonce, answer: "allow" })).status,
      409,
    );
    const replacementNonce = await approvalNonce();
    NodeAssert.notEqual(replacementNonce, staleNonce);
    NodeAssert.equal(
      (await adminPost("/approval", { nonce: replacementNonce, answer: "deny" })).status,
      303,
    );
    NodeAssert.deepEqual(await (await agent("/v1/run", replacement)).json(), { status: "denied" });
    NodeAssert.deepEqual(
      await (await agent("/v1/run", { ...run, set: undefined, keys: ["OTHER_TOKEN"] })).json(),
      { status: "denied" },
    );
    NodeAssert.deepEqual(await (await agent("/v1/run", run)).json(), {
      status: "approval_required",
    });
    const nonce = await approvalNonce();
    await NodeAssert.rejects(NodeFSP.access(target));
    NodeAssert.equal(
      (await adminPost("/approval", { nonce, answer: "allow" }, "https://other.example")).status,
      403,
    );
    NodeAssert.equal((await adminPost("/approval", { nonce, answer: "allow" })).status, 303);
    NodeAssert.deepEqual(await (await agent("/v1/run", run)).json(), {
      status: "completed",
      exitCode: 0,
    });
    NodeAssert.deepEqual(await (await agent("/v1/run", run)).json(), {
      status: "completed",
      exitCode: 0,
    });
    NodeAssert.equal(await NodeFSP.readFile(target, "utf8"), marker + "\n");
    NodeAssert.deepEqual(
      await (
        await agent("/v1/run", { ...run, requestId: "run:reuse", args: ["-e", "process.exit(5)"] })
      ).json(),
      { status: "completed", exitCode: 5 },
    );
    NodeAssert.deepEqual(await (await agent("/v1/run", { ...run, args: [] })).json(), {
      status: "denied",
    });
    NodeAssert.deepEqual(await (await agent("/v1/run", { ...run, threadId: "other" })).json(), {
      status: "approval_required",
    });
    NodeAssert.deepEqual(await (await agent("/v1/run", run, otherMachine)).json(), {
      status: "approval_required",
    });
    NodeAssert.equal((await adminPost("/tier", { machine: machineId, tier: "names" })).status, 303);
    NodeAssert.deepEqual(await (await agent("/v1/run", run)).json(), { status: "denied" });
    NodeAssert.equal(
      (await adminPost("/tier", { machine: machineId, tier: "blocked" })).status,
      303,
    );
    NodeAssert.deepEqual(await (await agent("/v1/list", {})).json(), { status: "denied" });
    NodeAssert.equal((await adminPost("/tier", { machine: machineId, tier: "ask" })).status, 303);
    for (let index = 0; index < 16; index += 1) {
      NodeAssert.deepEqual(
        await (await agent("/v1/run", { ...run, requestId: `pending:${index}` })).json(),
        { status: "approval_required" },
      );
    }
    NodeAssert.deepEqual(await (await agent("/v1/run", { ...run, requestId: "over-cap" })).json(), {
      status: "busy",
    });
    NodeAssert.deepEqual(
      await (
        await agent("/v1/run", { ...run, requestId: "same-machine-cap" }, otherMachine)
      ).json(),
      {
        status: "approval_required",
      },
    );
    await close();
    db.close();
    db = new NodeSqlite.DatabaseSync(state);
    server = createVault(config, db);
    url = await start();
    NodeAssert.deepEqual(await (await agent("/v1/run", run)).json(), {
      status: "completed",
      exitCode: 0,
    });
    NodeAssert.equal(await NodeFSP.readFile(target, "utf8"), marker + "\n");
    NodeAssert.equal((await adminPost("/tier", { machine: machineId, tier: "auto" })).status, 303);
    NodeAssert.deepEqual(
      await (await agent("/v1/run", { ...run, requestId: "automatic" })).json(),
      {
        status: "completed",
        exitCode: 0,
      },
    );
    NodeAssert.equal(await NodeFSP.readFile(target, "utf8"), (marker + "\n").repeat(2));
    const missing = { ...run, requestId: "run:missing", tool: "missing" };
    for (let attempt = 0; attempt < 2; attempt += 1) {
      NodeAssert.deepEqual(await (await agent("/v1/run", missing)).json(), {
        status: "failed_to_start",
      });
    }
    db.prepare(
      `WITH RECURSIVE fixture(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM fixture WHERE n < 4096)
       INSERT INTO receipts(id, fingerprint, status, machine)
       SELECT 'fixture/' || n, 'synthetic', 'denied', ? FROM fixture`,
    ).run(machineId);
    NodeAssert.deepEqual(
      await (await agent("/v1/run", { ...run, requestId: "receipt-limit" })).json(),
      { status: "capacity_exhausted" },
    );
    NodeAssert.deepEqual(await (await agent("/v1/run", run)).json(), {
      status: "completed",
      exitCode: 0,
    });
    await close();
    server = createVault(
      {
        ...config,
        items: { OTHER_TOKEN: config.items.OTHER_TOKEN },
        sets: { Production: ["OTHER_TOKEN"] },
        tools: { verify: { ...config.tools.verify, secretVariables: ["OTHER_TOKEN"] } },
      },
      db,
    );
    url = await start();
    NodeAssert.deepEqual(await (await agent("/v1/run", run)).json(), {
      status: "completed",
      exitCode: 0,
    });
    NodeAssert.deepEqual(await (await agent("/v1/run", { ...run, args: [] })).json(), {
      status: "denied",
    });
    NodeAssert.deepEqual(await (await agent("/v1/run", legacy)).json(), {
      status: "outcome_unknown",
    });
    NodeAssert.deepEqual(
      await (await agent("/v1/run", { ...legacy, set: undefined, keys: legacyKeys })).json(),
      { status: "completed", exitCode: 7 },
    );
    NodeAssert.equal(await NodeFSP.readFile(target, "utf8"), (marker + "\n").repeat(2));
  } finally {
    await close();
    db.close();
    await NodeFSP.rm(testHome, { recursive: true, force: true });
  }
});
