import { OrchestratorMcpFailure } from "@t3tools/contracts";
import * as Effect from "effect/Effect";
import { VaultClient } from "../../../vault/VaultClient.ts";
import * as McpInvocationContext from "../../McpInvocationContext.ts";
import * as McpToolAccess from "../../McpToolAccess.ts";
import { assertFullAccess, loadCaller, unavailable } from "../../threadAccess.ts";
import { VaultToolkit } from "./tools.ts";

export const layer = McpToolAccess.toLayer(VaultToolkit, {
  vault_list: McpToolAccess.readsAsCaller((input) =>
    Effect.gen(function* () {
      const vault = yield* VaultClient;
      return yield* vault.list(input).pipe(Effect.mapError(() => unavailable()));
    }),
  ),
  vault_run: McpToolAccess.actsAsCaller((input) =>
    Effect.gen(function* () {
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
      const scope = yield* McpInvocationContext.McpInvocationContext;
      const thread = yield* McpInvocationContext.requireThreadScope(scope, "Vault tool runs");
      const vault = yield* VaultClient;
      return yield* vault
        .run({ ...input, threadId: thread.thread.threadId })
        .pipe(Effect.orElseSucceed(() => ({ status: "outcome_unknown" as const })));
    }),
  ),
});
