// oxlint-disable effecttsgo/node-builtin-import, effecttsgo/global-fetch -- Test the standalone Node service over real HTTP.
import * as NodeAssert from "node:assert/strict";
import * as NodeCrypto from "node:crypto";
import * as NodeFSP from "node:fs/promises";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import * as NodeSqlite from "node:sqlite";
import * as NodeTest from "node:test";
import { createVault, seal } from "./service.ts";

NodeTest.test("matrix policy, approval scope, and durable request claims", async () => {
  const testHome = await NodeFSP.mkdtemp(NodePath.join(NodeOS.tmpdir(), "vault-test-"));
  const state = NodePath.join(testHome, "state.sqlite");
  let db = new NodeSqlite.DatabaseSync(state);
  const digest = (value: string) => NodeCrypto.createHash("sha256").update(value).digest("hex");
  const machine = "studio-mac-fixture".repeat(2);
  const otherMachine = "deploy-vps-fixture".repeat(2);
  const admin = "vault-admin-fixture".repeat(2);
  const marker = "synthetic-credential";
  const origin = "http://127.0.0.1";
  const config = {
    origin,
    adminDigest: digest(admin),
    machines: { [digest(machine)]: "Studio Mac", [digest(otherMachine)]: "Deploy VPS" },
    tools: { verify: { path: process.execPath, cwd: testHome } },
    items: { "Website/Production/SITE_TOKEN": marker },
    sets: { Production: ["Website/Production/SITE_TOKEN"] },
  };
  const configBlob = seal(Buffer.from(JSON.stringify(config)), NodeCrypto.randomBytes(32));
  NodeAssert.equal(configBlob.includes(marker), false);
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
  const run = {
    requestId: "deploy",
    threadId: "thread-a",
    tool: "verify",
    set: "Production",
    args: [
      "-e",
      'require("node:fs").appendFileSync("runs", process.env.SITE_TOKEN + String.fromCharCode(10))',
    ],
  };
  try {
    NodeAssert.equal((await agent("/v1/list", {}, "invalid")).status, 403);
    NodeAssert.match(await matrix(), /Machine access matrix/);
    const list = await (await agent("/v1/list", {})).text();
    NodeAssert.equal(list.includes(marker), false);
    NodeAssert.match(list, /Website\/Production\/SITE_TOKEN/);
    NodeAssert.deepEqual(await (await agent("/v1/run", run)).json(), {
      status: "approval_required",
    });
    const id = (await matrix()).match(/name="id" value="([a-f0-9]+)"/)?.[1];
    if (id === undefined) throw new Error("No request card");
    await NodeAssert.rejects(NodeFSP.access(target));
    NodeAssert.equal(
      (await adminPost("/approval", { id, answer: "allow" }, "https://other.example")).status,
      403,
    );
    NodeAssert.equal((await adminPost("/approval", { id, answer: "allow" })).status, 303);
    NodeAssert.deepEqual(await (await agent("/v1/run", run)).json(), {
      status: "completed",
      exitCode: 0,
    });
    NodeAssert.deepEqual(await (await agent("/v1/run", run)).json(), {
      status: "completed",
      exitCode: 0,
    });
    NodeAssert.equal(await NodeFSP.readFile(target, "utf8"), marker + "\n");
    NodeAssert.deepEqual(await (await agent("/v1/run", { ...run, args: [] })).json(), {
      status: "denied",
    });
    NodeAssert.deepEqual(await (await agent("/v1/run", { ...run, threadId: "other" })).json(), {
      status: "approval_required",
    });
    NodeAssert.deepEqual(await (await agent("/v1/run", run, otherMachine)).json(), {
      status: "approval_required",
    });
    const machineId = digest(machine);
    NodeAssert.equal((await adminPost("/tier", { machine: machineId, tier: "names" })).status, 303);
    NodeAssert.deepEqual(await (await agent("/v1/run", run)).json(), { status: "denied" });
    NodeAssert.equal(
      (await adminPost("/tier", { machine: machineId, tier: "blocked" })).status,
      303,
    );
    NodeAssert.deepEqual(await (await agent("/v1/list", {})).json(), { status: "denied" });
    NodeAssert.equal((await adminPost("/tier", { machine: machineId, tier: "ask" })).status, 303);
    NodeAssert.deepEqual(await (await agent("/v1/run", { ...run, requestId: "again" })).json(), {
      status: "approval_required",
    });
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
  } finally {
    await close();
    db.close();
    await NodeFSP.rm(testHome, { recursive: true, force: true });
  }
});
