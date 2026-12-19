// oxlint-disable-next-line effecttsgo/node-builtin-import -- The token file must open without following symlinks or blocking on a FIFO.
import * as NodeFS from "node:fs";
// oxlint-disable-next-line effecttsgo/node-builtin-import -- Use one file descriptor to check permissions and read the token.
import * as NodeFSP from "node:fs/promises";
import { TrimmedNonEmptyString } from "@t3tools/contracts";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Schema from "effect/Schema";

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
  const tokenFile = env.T3CODE_VAULT_TOKEN_FILE;
  if (endpoint === undefined || tokenFile === undefined || !URL.canParse(endpoint)) return;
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
  return { origin: url.origin, tokenFile };
}

async function readToken(path: string) {
  const handle = await NodeFSP.open(
    path,
    NodeFS.constants.O_RDONLY | NodeFS.constants.O_NOFOLLOW | NodeFS.constants.O_NONBLOCK,
  );
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > 256 || (stat.mode & 0o077) !== 0) {
      throw new VaultUnavailable();
    }
    const buffer = new Uint8Array(257);
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
    const token = new TextDecoder().decode(buffer.subarray(0, bytesRead)).trim();
    if (!/^[A-Za-z0-9_-]{32,128}$/.test(token)) throw new VaultUnavailable();
    return token;
  } finally {
    await handle.close();
  }
}

const make = (config: NonNullable<ReturnType<typeof readVaultConfig>>) => {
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
    const token = yield* Effect.tryPromise({
      try: () => readToken(config.tokenFile),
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
};

export const layer = (config: NonNullable<ReturnType<typeof readVaultConfig>>) =>
  Layer.succeed(VaultClient, make(config));
