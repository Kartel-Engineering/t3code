import { OrchestratorMcpFailure } from "@t3tools/contracts";
import { McpSchema, Tool, Toolkit } from "effect/ai";
import * as ThreadManagement from "../../../orchestration-v2/ThreadManagementService.ts";
import {
  VaultClient,
  VaultListInput,
  VaultListResult,
  VaultRunInput,
  VaultRunResult,
} from "../../../vault/VaultClient.ts";
import * as McpInvocationContext from "../../McpInvocationContext.ts";

const shared = {
  failure: OrchestratorMcpFailure,
  failureMode: "return" as const,
  dependencies: [
    McpInvocationContext.McpInvocationContext,
    ThreadManagement.ThreadManagementService,
    VaultClient,
  ],
};

const VaultList = Tool.make("vault_list", {
  ...shared,
  description: "Find available secret names and named sets in Vault. No values are returned.",
  parameters: VaultListInput,
  success: VaultListResult,
})
  .annotate(Tool.Readonly, true)
  .annotate(Tool.Destructive, false)
  .annotate(McpSchema.EnabledWhen, McpInvocationContext.hiddenWithoutVaultCredential);

const VaultRun = Tool.make("vault_run", {
  ...shared,
  description:
    "Run an approved tool on the Vault host with the named keys or set injected privately. If approval is required, ask the operator to open the Vault matrix. Reuse the same requestId and arguments after approval or an uncertain outcome.",
  parameters: VaultRunInput,
  success: VaultRunResult,
})
  .annotate(Tool.Destructive, true)
  .annotate(McpSchema.EnabledWhen, McpInvocationContext.hiddenWithoutVaultCredential);

export const VaultToolkit = Toolkit.make(VaultList, VaultRun);
