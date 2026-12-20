// oxlint-disable-next-line effecttsgo/node-builtin-import -- Use OS flags to reject links and avoid blocking on a pipe.
import * as NodeFS from "node:fs";
// oxlint-disable-next-line effecttsgo/node-builtin-import -- Validate and read one credential descriptor.
import * as NodeFSP from "node:fs/promises";
import { TrimmedNonEmptyString } from "@t3tools/contracts";
import * as HostProcess from "@t3tools/shared/HostProcess";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Path from "effect/Path";
import * as Schema from "effect/Schema";

import * as ServerSecretStore from "../auth/ServerSecretStore.ts";

const Text = TrimmedNonEmptyString.check(Schema.isMaxLength(200));
const Name = Text.check(Schema.isPattern(/^[A-Za-z0-9_./ -]+$/));
const Names = Schema.Array(Name).check(Schema.isMaxLength(256));

export const VaultListInput = Schema.Struct({ query: Schema.optionalKey(Text) });
export const VaultRunInput = Schema.Struct({
  requestId: TrimmedNonEmptyString.check(
    Schema.isMaxLength(128),
    Schema.isPattern(/^[^\p{Cc}\p{Bidi_Control}]+$/u),
  ),
  tool: Name,
  args: Schema.Array(Schema.String.check(Schema.isMaxLength(1024))).check(Schema.isMaxLength(24)),
  keys: Schema.optionalKey(Schema.Array(Name).check(Schema.isMinLength(1), Schema.isMaxLength(32))),
  set: Schema.optionalKey(Name),
});
export const VaultListResult = Schema.Union([
  Schema.Struct({ status: Schema.Literal("ok"), keys: Names, sets: Names }),
  Schema.Struct({ status: Schema.Literal("denied") }),
]);
export const VaultRunResult = Schema.Union([
  Schema.Struct({
    status: Schema.Literals([
      "approval_required",
      "busy",
      "capacity_exhausted",
      "denied",
      "failed_to_start",
      "outcome_unknown",
      "unavailable",
    ]),
  }),
  Schema.Struct({ status: Schema.Literal("completed"), exitCode: Schema.Int }),
]);

export class VaultUnavailable extends Schema.TaggedError<VaultUnavailable>()(
  "VaultUnavailable",
  {},
) {}

class VaultOutcomeUnknown extends Schema.TaggedError<VaultOutcomeUnknown>()(
  "VaultOutcomeUnknown",
  {},
) {}

export class VaultClient extends Context.Service<
  VaultClient,
  {
    readonly list: (
      input: typeof VaultListInput.Type,
    ) => Effect.Effect<typeof VaultListResult.Type, VaultUnavailable>;
    readonly run: (
      input: typeof VaultRunInput.Type & { readonly threadId: string },
    ) => Effect.Effect<typeof VaultRunResult.Type>;
  }
>()("t3/vault/VaultClient") {}

export function readVaultConfig(env: NodeJS.ProcessEnv) {
  const endpoint = env.T3CODE_VAULT_URL;
  if (endpoint === undefined || !URL.canParse(endpoint)) return;
  const url = new URL(endpoint);
  const loopback = url.hostname === "127.0.0.1" || url.hostname === "[::1]";
  if (
    (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) ||
    url.username !== "" ||
    url.password !== "" ||
    url.pathname !== "/" ||
    url.search !== "" ||
    url.hash !== ""
  )
    return;
  return { origin: url.origin };
}

async function readToken(path: string, platform: NodeJS.Platform) {
  // Windows uses the controller directory's ACL. Its mode bits do not represent that ACL.
  const windowsFile =
    platform === "win32" ? await NodeFSP.lstat(path, { bigint: true }) : undefined;
  if (windowsFile !== undefined && !windowsFile.isFile()) throw new VaultUnavailable();
  const handle = await NodeFSP.open(
    path,
    NodeFS.constants.O_RDONLY | NodeFS.constants.O_NOFOLLOW | NodeFS.constants.O_NONBLOCK,
  );
  try {
    const stat = await handle.stat({ bigint: true });
    if (
      !stat.isFile() ||
      stat.size > 256n ||
      (windowsFile === undefined
        ? (stat.mode & 0o077n) !== 0n
        : stat.ino !== windowsFile.ino || stat.dev !== windowsFile.dev)
    ) {
      throw new VaultUnavailable();
    }
    const buffer = new Uint8Array(257);
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
    if (bytesRead > 256) throw new VaultUnavailable();
    const token = new TextDecoder().decode(buffer.subarray(0, bytesRead)).trim();
    if (!/^[A-Za-z0-9_-]{32,128}$/.test(token)) throw new VaultUnavailable();
    return token;
  } finally {
    await handle.close();
  }
}

const make = Effect.fn("VaultClient.make")(function* (
  config: NonNullable<ReturnType<typeof readVaultConfig>>,
) {
  const secrets = yield* ServerSecretStore.ServerSecretStore;
  const path = yield* Path.Path;
  const platform = yield* HostProcess.Platform;
  const tokenFile =
    secrets.directory === undefined
      ? undefined
      : path.join(secrets.directory, "vault-machine-token.bin");
  const readResponse = async <S extends Schema.ConstraintDecoder<unknown>>(
    path: "/v1/list" | "/v1/run",
    input: unknown,
    schema: S,
    token: string,
    signal: AbortSignal,
  ) => {
    // oxlint-disable-next-line effecttsgo/global-fetch -- Keep redirects disabled and bound decoded response bytes before schema validation.
    const response = await fetch(new URL(path, config.origin), {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      redirect: "error",
      cache: "no-store",
      signal: AbortSignal.any([signal, AbortSignal.timeout(15_000)]),
      body: JSON.stringify(input),
    });
    if (!response.ok || response.body === null) {
      await response.body?.cancel().catch(() => undefined);
      if (response.status === 401 || response.status === 403) {
        return Schema.decodeSync(schema)({ status: "denied" });
      }
      throw new VaultOutcomeUnknown();
    }
    const reader = response.body.getReader();
    const buffer = new Uint8Array(128 * 1024);
    let offset = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (offset + value.length > buffer.length) throw new VaultOutcomeUnknown();
        buffer.set(value, offset);
        offset += value.length;
      }
    } finally {
      await reader.cancel();
    }
    return Schema.decodeSync(Schema.fromJsonString(schema))(
      new TextDecoder().decode(buffer.subarray(0, offset)),
    );
  };
  const request = Effect.fn("VaultClient.request")(function* <
    S extends Schema.ConstraintDecoder<unknown>,
    E extends VaultUnavailable | VaultOutcomeUnknown,
  >(path: "/v1/list" | "/v1/run", input: unknown, schema: S, onDispatchFailure: () => E) {
    if (tokenFile === undefined) return yield* new VaultUnavailable();
    const token = yield* Effect.tryPromise({
      try: () => readToken(tokenFile, platform),
      catch: () => new VaultUnavailable(),
    });
    return yield* Effect.tryPromise({
      try: (signal) => readResponse(path, input, schema, token, signal),
      // A request that reached the broker can already have started the tool.
      catch: onDispatchFailure,
    });
  });

  return VaultClient.of({
    list: Effect.fn("VaultClient.list")((input: typeof VaultListInput.Type) =>
      request("/v1/list", input, VaultListResult, () => new VaultUnavailable()),
    ),
    run: Effect.fn("VaultClient.run")((input: typeof VaultRunInput.Type & { threadId: string }) =>
      request("/v1/run", input, VaultRunResult, () => new VaultOutcomeUnknown()).pipe(
        Effect.catchTags({
          VaultUnavailable: () => Effect.succeed({ status: "unavailable" as const }),
          VaultOutcomeUnknown: () => Effect.succeed({ status: "outcome_unknown" as const }),
        }),
      ),
    ),
  });
});

export const layer = (config: NonNullable<ReturnType<typeof readVaultConfig>>) =>
  Layer.effect(VaultClient, make(config));
