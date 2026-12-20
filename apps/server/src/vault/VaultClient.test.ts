// oxlint-disable-next-line effecttsgo/node-builtin-import -- Exercise the live HTTP boundary.
import * as NodeHttp from "node:http";
import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import * as HostProcess from "@t3tools/shared/HostProcess";
import { expect, it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Path from "effect/Path";
import * as ServerSecretStore from "../auth/ServerSecretStore.ts";
import * as ServerConfig from "../config.ts";
import { layer, readVaultConfig, VaultClient } from "./VaultClient.ts";

it.effect("keeps the broker credential on the configured origin and projects known fields", () =>
  Effect.gen(function* () {
    const secrets = yield* ServerSecretStore.ServerSecretStore;
    const token = "fake_test_credential".repeat(2);
    let mode: "list" | "redirect" | "denied" = "list";
    let redirected = false;
    let requests = 0;
    const server = NodeHttp.createServer((request, response) => {
      requests += 1;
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
    yield* secrets.set("vault-machine-token", new TextEncoder().encode(token));
    const config = readVaultConfig({
      T3CODE_VAULT_URL: `http://127.0.0.1:${address.port}`,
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
    const requestsBeforeInvalidCredential = requests;
    yield* secrets.set("vault-machine-token", new TextEncoder().encode("invalid token"));
    expect(yield* run).toEqual({ status: "unavailable" });
    yield* secrets.remove("vault-machine-token");
    expect(yield* run).toEqual({ status: "unavailable" });
    if ((yield* HostProcess.Platform) !== "win32") {
      const fs = yield* FileSystem.FileSystem;
      const path = yield* Path.Path;
      const directory = secrets.directory!;
      const otherFile = path.join(directory, "other-fixture");
      yield* fs.writeFileString(otherFile, token, { mode: 0o600 });
      yield* fs.symlink(otherFile, path.join(directory, "vault-machine-token.bin"));
      expect(yield* run).toEqual({ status: "unavailable" });
    }
    expect(requests).toBe(requestsBeforeInvalidCredential);
  }).pipe(
    Effect.provide(
      ServerSecretStore.layer.pipe(
        Layer.provide(ServerConfig.layerTest(process.cwd(), { prefix: "t3-vault-client-" })),
        Layer.provideMerge(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer)),
      ),
    ),
    Effect.scoped,
  ),
);
