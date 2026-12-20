// oxlint-disable-next-line effecttsgo/node-builtin-import -- Supply the native listener constructor to NodeHttpServer.
import * as NodeHttp from "node:http";
import * as NodeHttpServer from "@effect/platform-node/NodeHttpServer";
import * as HostProcess from "@t3tools/shared/HostProcess";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import { HttpServer } from "effect/http";
import * as NetAddress from "effect/net/NetAddress";

import { MCP_HTTP_PATH } from "../httpCors.ts";
import {
  guardHttpResponseWriteErrors,
  keepIdleConnections,
  rejectRequestsUntilServing,
} from "../httpResponseErrorGuard.ts";
import { readVaultConfig } from "./VaultClient.ts";

export const VaultWorkerListener = Context.Reference<
  { readonly server: HttpServer.HttpServer["Service"]; readonly endpoint: string } | undefined
>("t3/vault/VaultWorkerListener", { defaultValue: () => undefined });

export const layer = Layer.unwrap(
  Effect.gen(function* () {
    const config = readVaultConfig(yield* HostProcess.Environment);
    if (config === undefined) return Layer.empty;

    // The worker proxy allows this loopback address independently of the controller's.
    const host = (yield* HostProcess.Platform) === "linux" ? "127.0.0.17" : "::1";
    const controller = (yield* HttpServer.HttpServer).address;
    if (NetAddress.isInetAddress(controller)) {
      const address = NetAddress.toCanonical(controller.address);
      if (NetAddress.isUnspecified(address) || NetAddress.formatIp(address) === host) {
        return Layer.effectDiscard(
          Effect.logWarning("Vault MCP listener would overlap the controller's address"),
        );
      }
    }
    return Layer.effect(
      VaultWorkerListener,
      Effect.gen(function* () {
        const server = yield* HttpServer.HttpServer;
        if (!NetAddress.isInetAddress(server.address)) {
          return yield* Effect.die("Expected a TCP listener for Vault");
        }
        return {
          server,
          endpoint: `http://${NetAddress.formatUrlHostString(host)}:${server.address.port}${MCP_HTTP_PATH}`,
        };
      }),
    ).pipe(
      Layer.provide(
        NodeHttpServer.layer(
          () =>
            rejectRequestsUntilServing(
              keepIdleConnections(guardHttpResponseWriteErrors(NodeHttp.createServer())),
            ),
          { host, port: 0, gracefulShutdownTimeout: 0 },
        ),
      ),
      Layer.catch((cause) =>
        Layer.effectDiscard(Effect.logWarning("Vault MCP listener unavailable", { cause })),
      ),
    );
  }),
);
