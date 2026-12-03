// Firebase Cloud Messaging (HTTP v1): the Android provider, beside apns.ts and with the same rules.
//
// - Data-only messages. There is never a `notification` block, so Google is handed nothing to
//   show and the app builds every notification itself, after decrypting. The data carries the
//   kind and the registration id (`skwod_cred`) and nothing else: not the device's per-skwod
//   `tag` (it outlives a credential, so it would be a longer-lived pseudonym at Google), no
//   collapse key, no analytics label, no extra identifier. Google sees `skwod_cred`, an opaque
//   random id that changes with every registration and renewal: it can count how many skwods
//   wake a device and tell their wakes apart for a credential's lifetime — never which skwods.
// - The service account (Worker secret FCM_SERVICE_ACCOUNT_JSON) is held by this gateway only.
//   An OAuth2 access token is minted from it here (RS256 JWT-bearer assertion, WebCrypto) and
//   reused until five minutes before it expires. Only the resolved token is cached: an
//   in-flight exchange is never shared across requests (Workers forbid one request awaiting I/O
//   another request started).
// - Google's hosts are fixed. FCM_HOST / FCM_OAUTH_URL are honoured only when
//   FCM_TEST_ENDPOINTS is "1", which only the tests set.
// - Failures stay here: a missing or broken service account, a Google outage or a quota backoff
//   affects Android wakes only. APNs neither reads nor writes anything in this file.
// - Nothing is logged; an error never carries request data out of this module.

import type { Env } from "./env";
import type { Outcome } from "./apns";
import type { Wake } from "./validate";

export const FCM_SCOPE = "https://www.googleapis.com/auth/firebase.messaging";
const OAUTH_TOKEN_URL = "https://oauth2.googleapis.com/token";
const FCM_ORIGIN = "https://fcm.googleapis.com";
const FCM_TIMEOUT_MS = 10_000;
/** The assertion's own lifetime: Google accepts at most an hour. */
const ASSERTION_TTL_S = 3600;
/** An access token is reused until this long before Google says it expires. */
export const TOKEN_REFRESH_MARGIN_MS = 5 * 60 * 1000;

// TTLs. A message wake lives as long as an APNs alert (apns-expiration: one hour). A call rings
// for at most 45 s on the device, so a ring older than 30 s is not worth delivering: high
// priority, short TTL. A challenge lives as long as the APNs one (two minutes). Every value is a
// constant, so the TTL says nothing about the message beyond its kind — which the wake already does.
export const MESSAGE_TTL = "3600s";
export const CALL_TTL = "30s";
export const CHALLENGE_TTL = "120s";

/** Backoff after a provider-wide refusal (QUOTA_EXCEEDED for the project, UNAVAILABLE, INTERNAL). */
const QUOTA_BACKOFF_MIN_MS = 60_000; // Google: "a minimum initial delay of 1 minute"
const OUTAGE_BACKOFF_MIN_MS = 1_000;
const BACKOFF_MAX_MS = 10 * 60_000;

export interface ServiceAccount {
  projectId: string;
  clientEmail: string;
  privateKey: string;
  keyId?: string;
}

/** The fields this gateway needs from a service-account key file, or null if it is not one. */
export function parseServiceAccount(raw: string | undefined): ServiceAccount | null {
  if (typeof raw !== "string" || raw.length === 0) return null;
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    return null;
  }
  if (typeof data !== "object" || data === null) return null;
  const { project_id, client_email, private_key, private_key_id } = data as Record<string, unknown>;
  if (typeof project_id !== "string" || !/^[a-z][a-z0-9-]{4,61}[a-z0-9]$/.test(project_id)) return null;
  if (typeof client_email !== "string" || !/^[^@\s]+@[^@\s]+$/.test(client_email)) return null;
  if (typeof private_key !== "string" || !private_key.includes("PRIVATE KEY")) return null;
  const sa: ServiceAccount = { projectId: project_id, clientEmail: client_email, privateKey: private_key };
  if (typeof private_key_id === "string" && /^[A-Za-z0-9]{1,128}$/.test(private_key_id)) sa.keyId = private_key_id;
  return sa;
}

export function hasFcmConfig(env: Env): boolean {
  return parseServiceAccount(env.FCM_SERVICE_ACCOUNT_JSON) !== null;
}

function b64url(data: ArrayBuffer | Uint8Array | string): string {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data instanceof Uint8Array ? data : new Uint8Array(data);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function pemToDer(pem: string): Uint8Array {
  const b64 = pem
    .replace(/\\n/g, "\n")
    .replace(/-----[A-Z ]+-----/g, "")
    .replace(/\s+/g, "");
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

/** The overrides are for tests: honoured only with FCM_TEST_ENDPOINTS = "1", so a stray var in production never redirects the service-account assertion or the wakes. */
const testEndpoints = (env: Env) => env.FCM_TEST_ENDPOINTS === "1";
const tokenUrl = (env: Env) => (testEndpoints(env) && env.FCM_OAUTH_URL ? env.FCM_OAUTH_URL : OAUTH_TOKEN_URL);
const fcmOrigin = (env: Env) => new URL(testEndpoints(env) && env.FCM_HOST ? env.FCM_HOST : FCM_ORIGIN).origin;

/**
 * The signed JWT-bearer assertion Google exchanges for an access token: RS256 over
 * `{ iss: client_email, scope: firebase.messaging, aud: token endpoint, iat, exp: iat + 1 h }`,
 * with the key id in the header when the key file has one.
 */
export async function assertion(sa: ServiceAccount, aud: string, nowMs: number): Promise<string> {
  const key = await crypto.subtle.importKey("pkcs8", pemToDer(sa.privateKey), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const header: Record<string, string> = { alg: "RS256", typ: "JWT" };
  if (sa.keyId !== undefined) header["kid"] = sa.keyId;
  const iat = Math.floor(nowMs / 1000);
  const claims = { iss: sa.clientEmail, scope: FCM_SCOPE, aud, iat, exp: iat + ASSERTION_TTL_S };
  const signingInput = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(claims))}`;
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(signingInput));
  return `${signingInput}.${b64url(sig)}`;
}

// Per isolate. `ident` is the service account as configured, so a rotated key is never served a
// token minted for the old one.
let cachedToken: { ident: string; token: string; until: number } | null = null;
let backoff = { until: 0, streak: 0 };

/** Tests only: forget the cached access token and any backoff. */
export function resetFcmState(): void {
  cachedToken = null;
  backoff = { until: 0, streak: 0 };
}

/** A Google access token for FCM, from the cache while it has more than five minutes left. Null: could not mint one. */
export async function accessToken(env: Env, nowMs: number = Date.now()): Promise<string | null> {
  const ident = `${tokenUrl(env)}\n${env.FCM_SERVICE_ACCOUNT_JSON ?? ""}`;
  if (cachedToken !== null && cachedToken.ident === ident && nowMs < cachedToken.until) return cachedToken.token;
  // No shared in-flight exchange: a promise holding one request's fetch must not be awaited by
  // another request (Workers' cross-request I/O rule). Concurrent first wakes in one isolate
  // each mint; the first resolved token is cached for every later one.
  return mintAccessToken(env, nowMs, ident);
}

async function mintAccessToken(env: Env, nowMs: number, ident: string): Promise<string | null> {
  const sa = parseServiceAccount(env.FCM_SERVICE_ACCOUNT_JSON);
  if (sa === null) return null;
  try {
    const url = tokenUrl(env);
    const res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: await assertion(sa, url, nowMs) }).toString(),
      signal: AbortSignal.timeout(FCM_TIMEOUT_MS),
    });
    if (!res.ok) {
      await res.body?.cancel();
      return null;
    }
    const body = (await res.json().catch(() => null)) as { access_token?: unknown; expires_in?: unknown } | null;
    const token = body?.access_token;
    const expiresIn = body?.expires_in;
    if (typeof token !== "string" || token.length === 0 || typeof expiresIn !== "number" || !(expiresIn > 0)) return null;
    const lifeMs = expiresIn * 1000;
    // Normally 3599 s, so reused for ~55 minutes. A token that lives less than twice the margin
    // is reused for half its life instead.
    const reuseMs = lifeMs > 2 * TOKEN_REFRESH_MARGIN_MS ? lifeMs - TOKEN_REFRESH_MARGIN_MS : lifeMs / 2;
    cachedToken = { ident, token, until: nowMs + reuseMs };
    return token;
  } catch {
    return null;
  }
}

/**
 * Data values must be strings (FCM refuses anything else); none of these keys is reserved. The
 * device's `tag` stays sealed in the credential and is never handed to Google: `skwod_cred`
 * alone tells the app which of its registrations woke it.
 */
export function dataFor(wake: Wake): Record<string, string> {
  const data: Record<string, string> = { kind: wake.kind };
  if (wake.cred !== undefined) data["skwod_cred"] = wake.cred;
  return data;
}

/**
 * The whole `messages:send` body for a wake.
 *
 * - `message`: HIGH priority, so it is delivered at once even in Doze and the app may post its
 *   notification — the counterpart of APNs priority 10 for the alert. Google deprioritises an
 *   app whose high-priority messages do not lead to a visible notification; the app therefore
 *   shows one for every message wake (the generic one when it cannot decrypt), as iOS does.
 *   No collapse key: a per-registration key would group wakes per skwod in Google's own
 *   bookkeeping, and a fixed one would let one skwod's wake replace another's while the phone
 *   is offline. Uncollapsed wakes are bounded by the per-credential budgets, and if Google
 *   drops some the app syncs every skwod once (`onDeletedMessages`).
 * - `call`: HIGH priority, 30 s TTL: ring now or not at all.
 *
 * `restricted_package_name` makes Google drop the message unless the token belongs to that app.
 */
export function messageFor(wake: Wake): { message: Record<string, unknown> } {
  const call = wake.kind === "call";
  const android: Record<string, unknown> = {
    priority: "HIGH",
    ttl: call ? CALL_TTL : MESSAGE_TTL,
    restricted_package_name: wake.topic,
  };
  return { message: { token: wake.token, data: dataFor(wake), android } };
}

/**
 * A registration challenge: data-only, `skwod_challenge` alone, NORMAL priority (it leads to no
 * notification, and the app asks for it while it is in front, when normal messages arrive at
 * once), two minutes to live.
 */
export function challengeMessageFor(token: string, packageName: string, challenge: string): { message: Record<string, unknown> } {
  return {
    message: {
      token,
      data: { skwod_challenge: challenge },
      android: { priority: "NORMAL", ttl: CHALLENGE_TTL, restricted_package_name: packageName },
    },
  };
}

/** Seconds until FCM may be asked again after a provider-wide refusal; 0 when it may be now. */
export function fcmRetryAfterS(nowMs: number = Date.now()): number {
  return backoff.until > nowMs ? Math.ceil((backoff.until - nowMs) / 1000) : 0;
}

/**
 * Record a provider-wide refusal. A quota refusal backs off at once (a minute, doubling). An
 * outage does not on its FIRST failure unless Google sent `Retry-After`: a skwod retries a
 * failed call wake after 0.3-0.9 s, and refusing that retry locally would lose the ring. From the
 * second outage failure in a row: one second, doubling.
 */
function startBackoff(nowMs: number, kind: "quota" | "outage", retryAfterS: number | null): void {
  backoff.streak = Math.min(backoff.streak + 1, 16);
  const exponential =
    kind === "quota"
      ? QUOTA_BACKOFF_MIN_MS * 2 ** (backoff.streak - 1)
      : backoff.streak < 2
        ? 0
        : OUTAGE_BACKOFF_MIN_MS * 2 ** (backoff.streak - 2);
  const asked = retryAfterS === null ? 0 : retryAfterS * 1000;
  const waitMs = Math.min(Math.max(exponential, asked), BACKOFF_MAX_MS);
  if (waitMs > 0) backoff.until = Math.max(backoff.until, nowMs + waitMs);
}

function retryAfterOf(res: Response): number | null {
  const raw = res.headers.get("retry-after");
  if (raw === null || !/^\d{1,6}$/.test(raw.trim())) return null;
  return Number(raw.trim());
}

interface FcmErrorBody {
  status: string | null;
  errorCode: string | null;
  /** Fields a `google.rpc.BadRequest` names. */
  fields: string[];
  message: string;
  /** What a `google.rpc.QuotaFailure` says, lower-cased, to tell a device's quota from the project's. */
  quota: string;
}

function readError(body: unknown): FcmErrorBody {
  const out: FcmErrorBody = { status: null, errorCode: null, fields: [], message: "", quota: "" };
  const error = (body as { error?: unknown } | null)?.error;
  if (typeof error !== "object" || error === null) return out;
  const { status, message, details } = error as Record<string, unknown>;
  if (typeof status === "string") out.status = status;
  if (typeof message === "string") out.message = message;
  if (!Array.isArray(details)) return out;
  for (const d of details) {
    if (typeof d !== "object" || d === null) continue;
    const detail = d as Record<string, unknown>;
    const type = typeof detail["@type"] === "string" ? (detail["@type"] as string) : "";
    if (type.endsWith("google.firebase.fcm.v1.FcmError") && typeof detail["errorCode"] === "string") out.errorCode = detail["errorCode"];
    if (type.endsWith("google.rpc.BadRequest") && Array.isArray(detail["fieldViolations"])) {
      for (const v of detail["fieldViolations"]) {
        const field = (v as { field?: unknown } | null)?.field;
        if (typeof field === "string") out.fields.push(field);
      }
    }
    if (type.endsWith("google.rpc.QuotaFailure") && Array.isArray(detail["violations"])) {
      for (const v of detail["violations"]) {
        const { subject, description } = (v ?? {}) as { subject?: unknown; description?: unknown };
        out.quota += ` ${typeof subject === "string" ? subject : ""} ${typeof description === "string" ? description : ""}`.toLowerCase();
      }
    }
  }
  return out;
}

/**
 * INVALID_ARGUMENT means "this token is no good" ONLY when the error is about the token: Google's
 * documented answer for a bad token ("The registration token is not a valid FCM registration
 * token"), or a field violation naming `message.token` and nothing else. Any other
 * INVALID_ARGUMENT is a fault in this request — a payload bug — and must never make every skwod
 * drop every Android registration, so it is an upstream failure.
 */
function isBadToken(e: FcmErrorBody): boolean {
  if ((e.errorCode ?? e.status) !== "INVALID_ARGUMENT") return false;
  if (e.fields.length > 0) return e.fields.every((f) => f === "message.token");
  return /registration token/i.test(e.message);
}

type Mapped = { outcome: Outcome; backoff?: "quota" | "outage" };

/** What one FCM answer means. Exported for the tests. */
export function mapFcmError(status: number, body: unknown): Mapped {
  const e = readError(body);
  const code = e.errorCode ?? e.status;
  // The token is dead or never was one: drop the credential (410 to the skwod). Only on FCM's
  // own error code: a bare 404 NOT_FOUND (a wrong project id, say) is a fault on this side.
  if (e.errorCode === "UNREGISTERED") return { outcome: "gone" };
  if (isBadToken(e)) return { outcome: "gone" };
  // One device over Google's per-device rate: that device's problem, not a reason to stop
  // waking everyone else's phones.
  if (code === "QUOTA_EXCEEDED" || status === 429) {
    if (/device/.test(e.quota) || /device/i.test(e.message)) return { outcome: "upstream" };
    return { outcome: "upstream", backoff: "quota" };
  }
  if (code === "UNAVAILABLE" || code === "INTERNAL" || status >= 500) return { outcome: "upstream", backoff: "outage" };
  // SENDER_ID_MISMATCH, THIRD_PARTY_*, PERMISSION_DENIED, UNAUTHENTICATED, anything else: a
  // configuration problem on this side (a service account of the wrong project, say). Not the
  // token's fault, so the registration is kept for when it is fixed.
  return { outcome: "upstream" };
}

async function send(body: { message: Record<string, unknown> }, env: Env, nowMs: number): Promise<Outcome> {
  if (fcmRetryAfterS(nowMs) > 0) return "upstream";
  const sa = parseServiceAccount(env.FCM_SERVICE_ACCOUNT_JSON);
  if (sa === null) return "upstream";
  try {
    const token = await accessToken(env, nowMs);
    if (token === null) return "upstream";
    const origin = fcmOrigin(env);
    const res = await fetch(`${origin}/v1/projects/${sa.projectId}/messages:send`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(FCM_TIMEOUT_MS),
    });
    if (res.ok) {
      await res.body?.cancel();
      backoff.streak = 0;
      return "accepted";
    }
    const retryAfterS = retryAfterOf(res);
    const parsed = await res.json().catch(() => null);
    // The token was revoked or has expired early: mint a new one next time.
    if (res.status === 401) cachedToken = null;
    const mapped = mapFcmError(res.status, parsed);
    if (mapped.backoff !== undefined) startBackoff(nowMs, mapped.backoff, retryAfterS);
    return mapped.outcome;
  } catch {
    return "upstream";
  }
}

export function sendFcmWake(wake: Wake, env: Env, nowMs: number = Date.now()): Promise<Outcome> {
  return send(messageFor(wake), env, nowMs);
}

export function sendFcmChallenge(token: string, packageName: string, challenge: string, env: Env, nowMs: number = Date.now()): Promise<Outcome> {
  return send(challengeMessageFor(token, packageName, challenge), env, nowMs);
}
