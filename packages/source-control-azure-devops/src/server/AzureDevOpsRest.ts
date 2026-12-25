import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import * as Semaphore from "effect/Semaphore";
import * as Stream from "effect/Stream";
import * as HttpClient from "effect/http/HttpClient";
import type * as HttpClientError from "effect/http/HttpClientError";
import * as HttpClientRequest from "effect/http/HttpClientRequest";
import type * as HttpClientResponse from "effect/http/HttpClientResponse";
// oxlint-disable-next-line effecttsgo/node-builtin-import -- az's own config path layout, joined for the host platform.
import * as NodePath from "node:path";
import * as HostProcess from "@t3tools/shared/HostProcess";
import {
  collectUint8StreamChunks,
  collectUint8StreamText,
} from "@t3tools/provider-core/server/collectStreamText";
import * as SourceControlHost from "@t3tools/source-control-core/server/SourceControlHost";
import { retryAtFromHeader } from "@t3tools/source-control-core/server/SourceControlRateLimit";

import { AZ_TIMEOUT_MS } from "./AzureDevOpsCli.ts";
import * as AzureDevOpsCredentials from "./AzureDevOpsCredentials.ts";
import { isAzureDevOpsServicesUrl } from "./azureDevOpsPullRequestJson.ts";

/** Azure DevOps' application id, the resource every Entra token for it is issued to. */
const AZURE_DEVOPS_RESOURCE = "499b84ac-1321-427f-aa17-267ca6975798";
const REST_API_VERSION = "7.1";
/** Renew a token this long before Entra says it expires. */
const TOKEN_RENEW_MARGIN_MS = 5 * 60_000;
/** How long `az` is left alone after it could not issue a token. */
const TOKEN_RETRY_MS = 5 * 60_000;
/** How long an organization that refused the token is read through `az` instead. */
const ORGANIZATION_RETRY_MS = 15 * 60_000;
const TOKEN_TIMEOUT_MS = 30_000;
/** A JSON read slower than this falls back to `az`. */
const REQUEST_TIMEOUT_MS = 30_000;

const AccessTokenJson = Schema.fromJsonString(
  Schema.Struct({
    accessToken: Schema.NonEmptyString,
    expires_on: Schema.optional(Schema.Union([Schema.Number, Schema.NumberFromString])),
  }),
);
const decodeAccessToken = Schema.decodeEffect(AccessTokenJson);

interface HeldToken {
  readonly token: string;
  readonly renewAt: number;
  readonly generation: number;
  readonly accountGeneration: number;
}

export class AzureDevOpsRestRateLimitError extends Schema.TaggedError<AzureDevOpsRestRateLimitError>()(
  "AzureDevOpsRestRateLimitError",
  {
    status: Schema.Int,
    /** When the request may be sent again, in epoch milliseconds. */
    retryAt: Schema.optional(Schema.Number),
  },
) {
  get detail(): string {
    return "Azure DevOps API rate limit exceeded.";
  }

  override get message(): string {
    return `Azure DevOps answered HTTP ${this.status}: ${this.detail}`;
  }
}

/**
 * Reads over HTTP with the token `az login` holds, without starting `az`. `None` means this path is
 * unavailable and the caller reads through `az`, which keeps its credential rules and errors. A
 * throttled read fails instead, since `az` would send it again to an organization asking for a pause.
 */
export class AzureDevOpsRest extends Context.Service<
  AzureDevOpsRest,
  {
    readonly getJson: (input: {
      readonly cwd: string;
      /** An Azure DevOps Services URL, without `api-version`; any other URL answers `None`. */
      readonly url: string;
      readonly maxOutputBytes: number;
      /** Defaults to 7.1; some resources, such as connection data, exist only as previews. */
      readonly apiVersion?: string;
    }) => Effect.Effect<Option.Option<string>, AzureDevOpsRestRateLimitError>;
    /**
     * A read Azure takes as a POST and answers with a zip, such as a batch of blobs. `null` is an
     * archive over `maxOutputBytes`, which `az` would only download again.
     */
    readonly postForZip: (input: {
      readonly cwd: string;
      readonly url: string;
      readonly body: unknown;
      readonly maxOutputBytes: number;
    }) => Effect.Effect<Option.Option<Uint8Array | null>, AzureDevOpsRestRateLimitError>;
  }
>()("@t3tools/source-control-azure-devops/server/AzureDevOpsRest") {}

/** Credentials are per organization: `dev.azure.com/{org}`, or the whole host anywhere else. */
function organizationKey(url: URL): string {
  const [first] = url.pathname.split("/").filter(Boolean);
  return url.hostname.toLowerCase() === "dev.azure.com" && first !== undefined
    ? `${url.origin}/${first.toLowerCase()}`
    : url.origin.toLowerCase();
}

/** The collector drains what it truncates; stopping here closes an oversized download. */
const upTo = (response: HttpClientResponse.HttpClientResponse, maxBytes: number) => {
  let received = 0;
  return {
    stream: response.stream.pipe(
      Stream.takeUntil((chunk) => (received += chunk.byteLength) > maxBytes),
    ),
    maxBytes,
  };
};

const make = Effect.gen(function* () {
  const { process } = yield* SourceControlHost.SourceControlHost;
  const httpClient = HttpClient.withScope(yield* HttpClient.HttpClient);
  const credentials = yield* AzureDevOpsCredentials.AzureDevOpsCredentials;
  const tokenLock = yield* Semaphore.make(1);
  let held: HeldToken | null = null;
  let bearerGeneration = 0;
  let tokenRetryAt = 0;
  // Per organization, remember which saved PAT or bearer generation was refused.
  const refusals = new Map<
    string,
    { readonly until: number; readonly by: Redacted.Redacted<string> | number }
  >();
  const fileSystem = yield* FileSystem.FileSystem;
  const environment = yield* HostProcess.Environment;
  const profilePath = NodePath.join(
    environment.AZURE_CONFIG_DIR || NodePath.join(yield* HostProcess.HomeDirectory, ".azure"),
    "azureProfile.json",
  );
  let profileVersion: number | null | undefined;
  let accountGeneration = 0;

  // `az login` and `az account set` rewrite the profile. Whatever the old account was given or
  // refused no longer applies, so the next read asks az again.
  const followAccount = Effect.suspend(() => fileSystem.stat(profilePath)).pipe(
    Effect.map((info) => Option.getOrNull(Option.map(info.mtime, (date) => date.getTime()))),
    Effect.orElseSucceed(() => null),
    Effect.map((version) => {
      if (profileVersion !== undefined && version !== profileVersion) {
        accountGeneration += 1;
        held = null;
        tokenRetryAt = 0;
        for (const [organization, refusal] of refusals) {
          if (typeof refusal.by === "number") refusals.delete(organization);
        }
      }
      profileVersion = version;
    }),
  );

  const issueToken = Effect.fn("AzureDevOpsRest.issueToken")(function* (cwd: string) {
    return yield* process
      .run({
        operation: "AzureDevOpsRest.issueToken",
        command: "az",
        args: [
          "account",
          "get-access-token",
          "--resource",
          AZURE_DEVOPS_RESOURCE,
          "--only-show-errors",
          "--output",
          "json",
        ],
        cwd,
        timeoutMs: TOKEN_TIMEOUT_MS,
      })
      .pipe(
        Effect.flatMap((output) => decodeAccessToken(output.stdout.trim())),
        Effect.option,
      );
  });

  const token = Effect.fn("AzureDevOpsRest.token")(function* (cwd: string) {
    return yield* tokenLock.withPermit(
      Effect.gen(function* () {
        yield* followAccount;
        const now = yield* Clock.currentTimeMillis;
        if (held !== null && now < held.renewAt) return Option.some(held);
        if (now < tokenRetryAt) return Option.none<HeldToken>();
        const issued = yield* issueToken(cwd);
        if (Option.isNone(issued)) {
          held = null;
          tokenRetryAt = now + TOKEN_RETRY_MS;
          return Option.none<HeldToken>();
        }
        const expiresAt =
          issued.value.expires_on === undefined
            ? now + 30 * 60_000
            : issued.value.expires_on * 1000;
        const value = issued.value.accessToken;
        // az may return the same cached bearer when asked to renew it.
        const generation = held?.token === value ? held.generation : ++bearerGeneration;
        held = {
          token: value,
          renewAt: expiresAt - TOKEN_RENEW_MARGIN_MS,
          generation,
          accountGeneration,
        };
        return Option.some(held);
      }),
    );
  });

  // The enclosing read already has a span.
  const send = Effect.fnUntraced(function* <A>(input: {
    readonly cwd: string;
    readonly url: string;
    readonly apiVersion?: string | undefined;
    readonly request: (url: string) => HttpClientRequest.HttpClientRequest;
    /** What a real answer is sent as; a sign-in page is not. */
    readonly mediaType: string;
    readonly timeoutMs: number;
    readonly read: (
      response: HttpClientResponse.HttpClientResponse,
    ) => Effect.Effect<Option.Option<A>, HttpClientError.HttpClientError>;
  }): Effect.fn.Return<Option.Option<A>, AzureDevOpsRestRateLimitError> {
    const url = URL.parse(input.url);
    if (url === null || !isAzureDevOpsServicesUrl(url)) return Option.none();
    const organization = organizationKey(url);
    // A token saved for this organization is used instead of the az login account, chosen from
    // the URL as it will be sent. One that cannot be read sends nothing; the az path reports it.
    // Drop a refused token at the first read after its window, or once the organization uses
    // another, including reads that end below without sending anything.
    const now = yield* Clock.currentTimeMillis;
    for (const [held, refusal] of refusals) {
      if (refusal.until <= now) refusals.delete(held);
    }
    const saved = yield* credentials.savedToken(url.href).pipe(Effect.option);
    if (Option.isNone(saved)) return Option.none();
    const access = Option.isSome(saved.value)
      ? Option.some({ kind: "pat", token: saved.value.value } as const)
      : yield* token(input.cwd).pipe(
          Effect.map(Option.map((bearer) => ({ kind: "bearer", bearer }) as const)),
        );
    if (access._tag === "None") return Option.none();
    const credential = access.value;
    const refusedBy = credential.kind === "pat" ? credential.token : credential.bearer.generation;
    const refusal = refusals.get(organization);
    if (refusal !== undefined) {
      const same =
        typeof refusal.by === "number" || typeof refusedBy === "number"
          ? refusal.by === refusedBy
          : Redacted.value(refusal.by) === Redacted.value(refusedBy);
      if (same) return Option.none();
      refusals.delete(organization);
    }
    const authorize =
      credential.kind === "pat"
        ? HttpClientRequest.basicAuth("", Redacted.value(credential.token))
        : HttpClientRequest.bearerToken(credential.bearer.token);

    url.searchParams.set("api-version", input.apiVersion ?? REST_API_VERSION);
    const request = input
      .request(url.toString())
      .pipe(authorize, HttpClientRequest.accept(input.mediaType));
    return yield* httpClient.execute(request).pipe(
      Effect.flatMap(
        Effect.fnUntraced(function* (response) {
          const expected = (response.headers["content-type"] ?? "").includes(input.mediaType);
          const at = yield* Clock.currentTimeMillis;
          const retryAt = retryAtFromHeader(response.headers["retry-after"], at);
          // A refused credential answers 401, or 203 with a sign-in page.
          if (response.status === 401 || (response.status < 300 && !expected)) {
            if (
              credential.kind === "pat" ||
              (credential.bearer.accountGeneration === accountGeneration &&
                credential.bearer.generation === held?.generation)
            ) {
              refusals.set(organization, { until: at + ORGANIZATION_RETRY_MS, by: refusedBy });
            }
            if (response.status !== 401 || retryAt === undefined) return Option.none<A>();
          }
          if (response.status < 200 || response.status >= 300) {
            if (response.status !== 429 && retryAt === undefined) return Option.none<A>();
            return yield* new AzureDevOpsRestRateLimitError({ status: response.status, retryAt });
          }
          return yield* input.read(response);
        }),
      ),
      Effect.provideService(HttpClient.TracerDisabledWhen, () => true),
      Effect.scoped,
      // Only a successful bearer response needs to check for an account change.
      Effect.flatMap(
        Effect.fnUntraced(function* (result) {
          if (credential.kind === "pat" || Option.isNone(result)) return result;
          yield* tokenLock.withPermit(followAccount);
          return credential.bearer.accountGeneration === accountGeneration ? result : Option.none();
        }),
      ),
      Effect.timeoutOrElse({ duration: input.timeoutMs, orElse: () => Effect.succeedNone }),
      Effect.catchTags({ HttpClientError: () => Effect.succeedNone }),
    );
  });

  const getJson: AzureDevOpsRest["Service"]["getJson"] = Effect.fn("AzureDevOpsRest.getJson")(
    (input) =>
      send({
        cwd: input.cwd,
        url: input.url,
        apiVersion: input.apiVersion,
        request: HttpClientRequest.get,
        mediaType: "application/json",
        timeoutMs: REQUEST_TIMEOUT_MS,
        read: (response) =>
          collectUint8StreamText(upTo(response, input.maxOutputBytes)).pipe(
            Effect.map((body) =>
              body.truncated || body.invalidUtf8 ? Option.none() : Option.some(body.text),
            ),
          ),
      }),
  );

  const postForZip: AzureDevOpsRest["Service"]["postForZip"] = Effect.fn(
    "AzureDevOpsRest.postForZip",
  )((input) =>
    send({
      cwd: input.cwd,
      url: input.url,
      request: (url) =>
        HttpClientRequest.post(url).pipe(HttpClientRequest.bodyJsonUnsafe(input.body)),
      mediaType: "application/zip",
      // An archive takes as long as its size needs, so it gets the time `az` would.
      timeoutMs: AZ_TIMEOUT_MS,
      read: (response) =>
        collectUint8StreamChunks(upTo(response, input.maxOutputBytes)).pipe(
          Effect.map(({ chunks, bytes, truncated }) =>
            Option.some(truncated ? null : Buffer.concat(chunks, bytes)),
          ),
        ),
    }),
  );

  return AzureDevOpsRest.of({ getJson, postForZip });
});

export const layer = Layer.effect(AzureDevOpsRest, make);
