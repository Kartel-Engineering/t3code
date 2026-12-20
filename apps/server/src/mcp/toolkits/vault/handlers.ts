import { OrchestratorMcpFailure } from "@t3tools/contracts";
import * as Effect from "effect/Effect";
import { VaultClient } from "../../../vault/VaultClient.ts";
import * as McpInvocationContext from "../../McpInvocationContext.ts";
import * as McpToolAccess from "../../McpToolAccess.ts";
import { assertFullAccess, loadCaller, unavailable } from "../../threadAccess.ts";
import { VaultToolkit } from "./tools.ts";

const vaultThread = McpInvocationContext.McpInvocationContext.pipe(
  Effect.flatMap((scope) => McpInvocationContext.requireThreadScope(scope, "Vault")),
  Effect.filterOrFail(
    (scope) => scope.thread.vaultOnly === true,
    () =>
      new OrchestratorMcpFailure({
        code: "capability_denied",
        message: "Vault requires an isolated thread credential.",
      }),
  ),
);

export const layer = McpToolAccess.toLayer(VaultToolkit, {
  vault_list: McpToolAccess.readsAsCaller((input) =>
    Effect.gen(function* () {
      yield* vaultThread;
      const vault = yield* VaultClient;
      return yield* vault.list(input).pipe(Effect.mapError(() => unavailable()));
    }),
  ),
  vault_run: McpToolAccess.actsAsCaller((input) =>
    Effect.gen(function* () {
      const thread = yield* vaultThread;
      yield* assertFullAccess(
        yield* loadCaller(),
        "Vault tool runs need full-access/default mode.",
      );
      if ((input.keys === undefined) === (input.set === undefined)) {
        return yield* new OrchestratorMcpFailure({
          code: "invalid_request",
          message: "Select either individual keys or one named Vault set.",
        });
      }
      const vault = yield* VaultClient;
      return yield* vault.run({ ...input, threadId: thread.thread.threadId });
    }),
  ),
});
