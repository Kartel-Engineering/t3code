// oxlint-disable effecttsgo/node-builtin-import -- The fixture uses a real HTTP peer and a private token file.
import * as NodeFSP from "node:fs/promises";
import * as NodeHttp from "node:http";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import { expect, it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import { layer, readVaultConfig, VaultClient } from "./VaultClient.ts";

it.effect("keeps the broker credential on the configured origin and projects known fields", () =>
  Effect.gen(function* () {
    const directory = yield* Effect.acquireRelease(
      Effect.promise(() => NodeFSP.mkdtemp(NodePath.join(NodeOS.tmpdir(), "t3-vault-client-"))),
      (path) => Effect.promise(() => NodeFSP.rm(path, { recursive: true, force: true })),
    );
    const tokenFile = NodePath.join(directory, "token");
    const token = "fake_test_credential".repeat(2);
    let mode: "list" | "redirect" | "denied" = "list";
    let redirected = false;
    const server = NodeHttp.createServer((request, response) => {
      if (request.url === "/redirected") redirected = true;
      if (mode === "denied" || request.headers.authorization !== `Bearer ${token}`) {
        response.writeHead(403).end();
      } else if (mode === "redirect") {
        response.writeHead(307, { Location: "/redirected" }).end();
      } else {
        response.writeHead(200, { "content-type": "application/json" }).end(
          JSON.stringify({
            status: "ok",
            keys: ["SITE_TOKEN"],
            sets: ["website"],
            unexpected: token,
          }),
        );
      }
    });
    yield* Effect.acquireRelease(
      Effect.promise(
        () =>
          new Promise<void>((resolve, reject) => {
            server.once("error", reject).listen(0, "127.0.0.1", resolve);
          }),
      ),
      () =>
        Effect.promise(
          () =>
            new Promise<void>((resolve) => {
              server.close(() => resolve());
              server.closeAllConnections();
            }),
        ),
    );
    const address = server.address();
    if (address === null || typeof address === "string") throw new Error("TCP server required");
    yield* Effect.promise(() => NodeFSP.writeFile(tokenFile, token, { mode: 0o600 }));
    const config = readVaultConfig({
      T3CODE_VAULT_URL: `http://127.0.0.1:${address.port}`,
      T3CODE_VAULT_TOKEN_FILE: tokenFile,
    });
    if (config === undefined) throw new Error("Expected a loopback Vault URL");
    const list = VaultClient.use((client) => client.list({})).pipe(Effect.provide(layer(config)));
    const run = VaultClient.use((client) =>
      client.run({
        threadId: "mcp:thread%3Afixture",
        requestId: "run:deploy",
        tool: "verify",
        args: [],
        keys: ["SITE_TOKEN"],
      }),
    ).pipe(Effect.provide(layer(config)));
    expect(yield* list).toEqual({ status: "ok", keys: ["SITE_TOKEN"], sets: ["website"] });
    mode = "redirect";
    expect((yield* Effect.flip(list))._tag).toBe("VaultUnavailable");
    expect(yield* run).toEqual({ status: "outcome_unknown" });
    expect(redirected).toBe(false);
    mode = "denied";
    expect(yield* run).toEqual({ status: "denied" });
    yield* Effect.promise(() => NodeFSP.rm(tokenFile));
    expect(yield* run).toEqual({ status: "unavailable" });
  }).pipe(Effect.scoped),
);
