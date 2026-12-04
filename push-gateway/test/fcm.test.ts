// The Android provider: FCM HTTP v1 behind the same routes, rules and limits as APNs. FCM and
// Google's OAuth endpoint are mocked by stubbing `fetch`, as gateway.test.ts does for APNs.
import { reset, runInDurableObject } from "cloudflare:test";
import { env as baseEnv } from "cloudflare:workers";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Env } from "../src/env";
import worker from "../src/index";
import { CREDENTIAL_RE, mint as mintCredential, open as openCredential } from "../src/creds";
import {
  CALL_TTL,
  CHALLENGE_TTL,
  FCM_SCOPE,
  MESSAGE_TTL,
  TOKEN_REFRESH_MARGIN_MS,
  accessToken,
  assertion,
  mapFcmError,
  parseServiceAccount,
  resetFcmState,
} from "../src/fcm";
import { MAX_BODY_BYTES } from "../src/validate";

const PKG = "com.example.skwod";
const IOS_TOPIC = "com.example.skwod.ios";
const SALT = "test-rate-key-salt-0123456789abcdef";
const SECRET = "test-wake-credential-secret-0123456789abcdef";
const TAG = "Zk3_device-chosen-tag";
const FCM = "http://fcm.test";
const OAUTH = "http://oauth.test/token";
const APNS = "http://apns.test";
const PROJECT = "skwod-test-project";
const CLIENT_EMAIL = "fcm-sender@skwod-test-project.example.com";
const KEY_ID = "0123456789abcdef0123456789abcdef01234567";
const SEND_URL = `${FCM}/v1/projects/${PROJECT}/messages:send`;

let serviceAccount: string;
let rsaPublic: CryptoKey;
let apnsPem: string;

interface Seen {
  url: string;
  headers: Record<string, string>;
  body: string;
}
let seen: Seen[];
let respondFcm: (req: Seen) => Response;
let respondApns: (req: Seen) => Response;
let respondOAuth: (req: Seen) => Response;
let accessCounter: number;

function toPem(der: ArrayBuffer): string {
  const b64 = btoa(String.fromCharCode(...new Uint8Array(der)));
  return `-----BEGIN PRIVATE KEY-----\n${b64.match(/.{1,64}/g)!.join("\n")}\n-----END PRIVATE KEY-----\n`;
}

function b64urlDecode(s: string): Uint8Array {
  return Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
}
const decodeJson = (s: string) => JSON.parse(new TextDecoder().decode(b64urlDecode(s))) as Record<string, unknown>;

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
function randomChars(n: number): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) => ALPHABET[b % 64]).join("");
}
/** The shape of a real FCM registration token: `<instance id>:APA91b<…>`, mixed case. */
const fcmToken = (len = 163) => `${randomChars(22)}:APA91b${randomChars(len - 29)}`;
const apnsToken = () => Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) => b.toString(16).padStart(2, "0")).join("");

function testEnv(overrides: Partial<Env> = {}): Env {
  return {
    RATE_LIMITER: baseEnv.RATE_LIMITER,
    ALLOWED_TOPICS: IOS_TOPIC,
    ALLOWED_FCM_PACKAGES: PKG,
    RATE_KEY_SALT: SALT,
    WAKE_CRED_SECRET: SECRET,
    FCM_SERVICE_ACCOUNT_JSON: serviceAccount,
    FCM_HOST: FCM,
    FCM_OAUTH_URL: OAUTH,
    FCM_TEST_ENDPOINTS: "1",
    APNS_KEY_P8: apnsPem,
    APNS_KEY_ID: "TESTKEYID1",
    APNS_TEAM_ID: "TESTTEAM01",
    APNS_HOST: APNS,
    APNS_SANDBOX_HOST: "http://sandbox.apns.test",
    APNS_TEST_ENDPOINTS: "1",
    ...overrides,
  };
}

const post = (path: string, body: unknown, overrides: Partial<Env> = {}) =>
  worker.fetch(
    new Request(`https://gateway.test${path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: typeof body === "string" ? body : JSON.stringify(body),
    }),
    testEnv(overrides),
  );

const fcmSends = () => seen.filter((s) => s.url === SEND_URL);
const oauthCalls = () => seen.filter((s) => s.url === OAUTH);
const apnsSends = () => seen.filter((s) => s.url.startsWith(APNS));
const sentMessage = (s: Seen) => (JSON.parse(s.body) as { message: Record<string, unknown> }).message;

const fcmError = (status: number, errorCode: string | null, extra: { message?: string; details?: unknown[]; status?: string; headers?: Record<string, string> } = {}) => () =>
  Response.json(
    {
      error: {
        code: status,
        message: extra.message ?? "error",
        status: extra.status ?? errorCode ?? "UNKNOWN",
        details: [...(errorCode === null ? [] : [{ "@type": "type.googleapis.com/google.firebase.fcm.v1.FcmError", errorCode }]), ...(extra.details ?? [])],
      },
    },
    { status, headers: extra.headers ?? {} },
  );

/** Ask for a challenge and return the value the mocked FCM was asked to deliver. */
async function challengeFor(token: string, overrides: Partial<Env> = {}): Promise<string> {
  const before = fcmSends().length;
  const res = await post("/v1/challenge", { fcm_token: token, topic: PKG }, overrides);
  expect(res.status).toBe(202);
  const sends = fcmSends();
  expect(sends.length).toBe(before + 1);
  return (sentMessage(sends[sends.length - 1]!)["data"] as Record<string, string>)["skwod_challenge"]!;
}

interface Registered {
  token: string;
  credential: string;
  revoke: string;
  id: string;
  expires_at: number;
}

async function registerAndroid(extra: Record<string, unknown> = {}, token: string = fcmToken()): Promise<Registered> {
  const challenge = await challengeFor(token);
  const res = await post("/v1/register", { fcm_token: token, topic: PKG, challenge, ...extra });
  expect(res.status).toBe(200);
  return { token, ...((await res.json()) as Omit<Registered, "token">) };
}

const credWake = (credential: string, kind: "message" | "call" = "message", overrides: Partial<Env> = {}) =>
  post("/v1/wake", { credential, kind }, overrides);

beforeAll(async () => {
  // Generated per run; no private key is ever committed.
  const rsa = (await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  rsaPublic = rsa.publicKey;
  serviceAccount = JSON.stringify({
    type: "service_account",
    project_id: PROJECT,
    private_key_id: KEY_ID,
    private_key: toPem((await crypto.subtle.exportKey("pkcs8", rsa.privateKey)) as ArrayBuffer),
    client_email: CLIENT_EMAIL,
    token_uri: "https://oauth2.googleapis.com/token",
  });
  const ec = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  apnsPem = toPem((await crypto.subtle.exportKey("pkcs8", ec.privateKey)) as ArrayBuffer);
});

beforeEach(async () => {
  await reset();
  resetFcmState();
  seen = [];
  accessCounter = 0;
  respondFcm = () => Response.json({ name: `projects/${PROJECT}/messages/0:1` });
  respondApns = () => new Response(null, { status: 200 });
  respondOAuth = () => Response.json({ access_token: `ya29.test-${++accessCounter}`, expires_in: 3599, token_type: "Bearer" });
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const req = new Request(input, init);
      const record: Seen = { url: req.url, headers: Object.fromEntries(req.headers), body: await req.text() };
      seen.push(record);
      if (record.url === OAUTH) return respondOAuth(record);
      if (record.url.startsWith(FCM)) return respondFcm(record);
      return respondApns(record);
    }),
  );
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("service account and OAuth2 access token", () => {
  it("signs an RS256 JWT-bearer assertion Google accepts: header, claims and signature", async () => {
    await registerAndroid(); // the challenge needed an access token
    expect(oauthCalls()).toHaveLength(1);
    const call = oauthCalls()[0]!;
    expect(call.headers["content-type"]).toBe("application/x-www-form-urlencoded");
    const form = new URLSearchParams(call.body);
    expect([...form.keys()].sort()).toEqual(["assertion", "grant_type"]);
    expect(form.get("grant_type")).toBe("urn:ietf:params:oauth:grant-type:jwt-bearer");

    const jwt = form.get("assertion")!;
    const parts = jwt.split(".");
    expect(parts).toHaveLength(3);
    for (const p of parts) expect(p).toMatch(/^[A-Za-z0-9_-]+$/); // base64url, unpadded
    expect(decodeJson(parts[0]!)).toEqual({ alg: "RS256", typ: "JWT", kid: KEY_ID });
    const claims = decodeJson(parts[1]!);
    expect(Object.keys(claims).sort()).toEqual(["aud", "exp", "iat", "iss", "scope"]);
    expect(claims["iss"]).toBe(CLIENT_EMAIL);
    expect(claims["scope"]).toBe(FCM_SCOPE);
    expect(claims["aud"]).toBe(OAUTH);
    expect(claims["exp"]).toBe((claims["iat"] as number) + 3600);
    expect(Math.abs((claims["iat"] as number) - Date.now() / 1000)).toBeLessThan(5);
    const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", rsaPublic, b64urlDecode(parts[2]!), new TextEncoder().encode(`${parts[0]}.${parts[1]}`));
    expect(ok).toBe(true);
  });

  it("uses Google's real token endpoint as the audience when not overridden", async () => {
    const sa = parseServiceAccount(serviceAccount)!;
    const jwt = await assertion(sa, "https://oauth2.googleapis.com/token", Date.UTC(2026, 0, 1));
    expect(decodeJson(jwt.split(".")[1]!)).toMatchObject({ aud: "https://oauth2.googleapis.com/token", iat: Date.UTC(2026, 0, 1) / 1000 });
  });

  it("accepts a key pasted with escaped newlines, and refuses what is not a service account", () => {
    const parsed = JSON.parse(serviceAccount) as Record<string, string>;
    const oneLine = JSON.stringify({ ...parsed, private_key: parsed["private_key"]!.replace(/\n/g, "\\n") });
    expect(parseServiceAccount(oneLine)).not.toBeNull();
    for (const bad of [undefined, "", "{", "[]", JSON.stringify({ ...parsed, project_id: "" }), JSON.stringify({ ...parsed, client_email: 5 }), JSON.stringify({ ...parsed, private_key: "nope" })]) {
      expect(parseServiceAccount(bad)).toBeNull();
    }
  });

  it("caches the access token until five minutes before it expires, then mints a new one", async () => {
    const env = testEnv();
    const t0 = Date.UTC(2026, 5, 1);
    expect(await accessToken(env, t0)).toBe("ya29.test-1");
    expect(await accessToken(env, t0 + 1000)).toBe("ya29.test-1");
    expect(await accessToken(env, t0 + 3599_000 - TOKEN_REFRESH_MARGIN_MS - 1)).toBe("ya29.test-1");
    expect(oauthCalls()).toHaveLength(1);
    expect(await accessToken(env, t0 + 3599_000 - TOKEN_REFRESH_MARGIN_MS)).toBe("ya29.test-2");
    expect(oauthCalls()).toHaveLength(2);
  });

  it("never shares an in-flight exchange across requests; once resolved, many wakes use one token", async () => {
    const env = testEnv();
    // Each concurrent caller runs its own exchange (Workers: no awaiting another request's I/O).
    const tokens = await Promise.all([accessToken(env), accessToken(env), accessToken(env)]);
    expect(tokens.every((t) => t !== null && t.startsWith("ya29.test-"))).toBe(true);
    expect(oauthCalls()).toHaveLength(3);
    // What is cached is a resolved token, reused from then on.
    const cached = await accessToken(env);
    expect(tokens).toContain(cached);
    expect(oauthCalls()).toHaveLength(3);
    resetFcmState();
    seen.length = 0;
    accessCounter = 0;

    const a = await registerAndroid();
    const b = await registerAndroid();
    expect((await credWake(a.credential)).status).toBe(202);
    expect((await credWake(b.credential)).status).toBe(202);
    expect(oauthCalls()).toHaveLength(1);
    for (const s of fcmSends()) expect(s.headers["authorization"]).toBe("Bearer ya29.test-1");
  });

  it("a rotated service account gets a token of its own; a failed exchange is not cached", async () => {
    const env = testEnv();
    expect(await accessToken(env)).toBe("ya29.test-1");
    const rotated = JSON.stringify({ ...(JSON.parse(serviceAccount) as object), private_key_id: "rotated0" });
    expect(await accessToken(testEnv({ FCM_SERVICE_ACCOUNT_JSON: rotated }))).toBe("ya29.test-2");

    resetFcmState();
    respondOAuth = () => Response.json({ error: "invalid_grant" }, { status: 400 });
    expect(await accessToken(env)).toBeNull();
    respondOAuth = () => Response.json({ access_token: "ya29.after", expires_in: 3599 });
    expect(await accessToken(env)).toBe("ya29.after");
  });

  it("FCM_HOST / FCM_OAUTH_URL are ignored unless FCM_TEST_ENDPOINTS is \"1\": production uses Google's hosts", async () => {
    for (const flag of [undefined, "", "0", "true"]) {
      resetFcmState();
      seen.length = 0;
      const reg = await registerAndroid();
      seen.length = 0;
      resetFcmState();
      expect((await credWake(reg.credential, "message", { FCM_TEST_ENDPOINTS: flag })).status).toBe(503); // the stub answers Google's hosts as APNs would: not a token
      expect(seen.map((s) => new URL(s.url).origin)).toEqual(["https://oauth2.googleapis.com"]);
      expect(seen.some((s) => s.url.startsWith(FCM) || s.url === OAUTH)).toBe(false);
    }
    // With the token cached, the send itself goes to fcm.googleapis.com.
    resetFcmState();
    seen.length = 0;
    const reg = await registerAndroid();
    respondApns = (req) => (req.url.startsWith("https://oauth2.googleapis.com") ? Response.json({ access_token: "ya29.google", expires_in: 3599 }) : new Response("{}", { status: 200 }));
    resetFcmState();
    seen.length = 0;
    expect((await credWake(reg.credential, "message", { FCM_TEST_ENDPOINTS: undefined })).status).toBe(202);
    expect(seen.map((s) => s.url)).toEqual(["https://oauth2.googleapis.com/token", `https://fcm.googleapis.com/v1/projects/${PROJECT}/messages:send`]);
  });

  it("a 401 from FCM throws the cached token away", async () => {
    const reg = await registerAndroid();
    respondFcm = fcmError(401, null, { status: "UNAUTHENTICATED" });
    expect((await credWake(reg.credential)).status).toBe(503);
    respondFcm = () => Response.json({ name: "ok" });
    expect((await credWake(reg.credential, "call")).status).toBe(202);
    expect(oauthCalls()).toHaveLength(2);
    expect(fcmSends().at(-1)!.headers["authorization"]).toBe("Bearer ya29.test-2");
  });
});

describe("FCM messages: data-only, constant, nothing extra", () => {
  it("a message wake: data-only, HIGH, one hour, no collapse key, no tag, restricted to the package", async () => {
    const reg = await registerAndroid({ tag: TAG });
    seen.length = 0;
    expect((await credWake(reg.credential, "message")).status).toBe(202);
    expect(fcmSends()).toHaveLength(1);
    const send = fcmSends()[0]!;
    expect(send.headers["content-type"]).toBe("application/json");
    const message = sentMessage(send);
    expect(Object.keys(message).sort()).toEqual(["android", "data", "token"]);
    expect(message["token"]).toBe(reg.token);
    expect(message).not.toHaveProperty("notification");
    expect(message).not.toHaveProperty("fcm_options");
    // The device's tag stays sealed in the credential: Google gets the registration id alone.
    expect(message["data"]).toEqual({ kind: "message", skwod_cred: reg.id });
    expect(send.body).not.toContain(TAG);
    for (const v of Object.values(message["data"] as object)) expect(typeof v).toBe("string");
    // No collapse key: nothing groups wakes per skwod at Google.
    expect(message["android"]).toEqual({ priority: "HIGH", ttl: MESSAGE_TTL, restricted_package_name: PKG });
    expect(MESSAGE_TTL).toBe("3600s");
    // The whole request names nothing but the token, the package and the values the device chose.
    expect(Object.keys(JSON.parse(send.body) as object)).toEqual(["message"]);
    expect(send.body).not.toMatch(/notification|analytics|title|body|sender|channel|server/i);
  });

  it("a call wake: HIGH, 30 s, never collapsed, never downgraded to a message", async () => {
    const reg = await registerAndroid({ tag: TAG });
    seen.length = 0;
    expect((await credWake(reg.credential, "call")).status).toBe(202);
    const message = sentMessage(fcmSends()[0]!);
    expect(message["data"]).toEqual({ kind: "call", skwod_cred: reg.id });
    expect(message["android"]).toEqual({ priority: "HIGH", ttl: CALL_TTL, restricted_package_name: PKG });
    expect(CALL_TTL).toBe("30s");
    expect(message).not.toHaveProperty("notification");
  });

  it("a challenge: data-only, NORMAL priority, two minutes, the value and nothing else", async () => {
    const token = fcmToken();
    const value = await challengeFor(token);
    expect(value).toMatch(/^c1\.[A-Za-z0-9_-]{75}$/);
    const message = sentMessage(fcmSends()[0]!);
    expect(message).toEqual({ token, data: { skwod_challenge: value }, android: { priority: "NORMAL", ttl: CHALLENGE_TTL, restricted_package_name: PKG } });
    expect(CHALLENGE_TTL).toBe("120s");
    expect(apnsSends()).toHaveLength(0);
  });
});

describe("registration by challenge", () => {
  it("challenge -> register -> wake round trip; the FCM token is kept exactly as given", async () => {
    const token = fcmToken();
    expect(token).toMatch(/[A-Z]/);
    const reg = await registerAndroid({ tag: TAG }, token);
    expect(reg.credential).toMatch(CREDENTIAL_RE);
    expect(reg.revoke).toMatch(/^r1\./);
    // Opaque: the token, package and tag are not readable in what the skwod will hold.
    const raw = new TextDecoder("latin1").decode(b64urlDecode(reg.credential.slice(3)));
    for (const secret of [token, PKG, TAG]) {
      expect(reg.credential).not.toContain(secret);
      expect(raw).not.toContain(secret);
    }
    const opened = await openCredential(SECRET, reg.credential);
    expect(opened).toMatchObject({ platform: "fcm", apns: token, voip: null, topic: PKG, tag: TAG });
    expect((await credWake(reg.credential)).status).toBe(202);
    expect(sentMessage(fcmSends().at(-1)!)["token"]).toBe(token);
  });

  it("a challenge works once, for its own token, and an APNs challenge is no proof for FCM", async () => {
    const token = fcmToken();
    const challenge = await challengeFor(token);
    expect((await post("/v1/register", { fcm_token: fcmToken(), topic: PKG, challenge })).status).toBe(403);
    // The same characters in another case are another FCM token.
    const swapped = token.replace(/[a-z]/, (c) => c.toUpperCase());
    expect((await post("/v1/register", { fcm_token: swapped, topic: PKG, challenge })).status).toBe(403);
    expect((await post("/v1/register", { fcm_token: token, topic: PKG, challenge })).status).toBe(200);
    expect((await post("/v1/register", { fcm_token: token, topic: PKG, challenge })).status).toBe(403);

    const apns = apnsToken();
    expect((await post("/v1/challenge", { apns_token: apns, topic: IOS_TOPIC })).status).toBe(202);
    const apnsChallenge = (JSON.parse(apnsSends()[0]!.body) as { skwod_challenge: string }).skwod_challenge;
    // A hex string is a valid-looking FCM token too; the challenge is bound to the platform.
    expect((await post("/v1/register", { fcm_token: apns, topic: PKG, challenge: apnsChallenge })).status).toBe(403);
  });

  it("renewal with a revoke token of a live FCM credential, never with a wake credential", async () => {
    const reg = await registerAndroid();
    const renewed = await post("/v1/register", { fcm_token: reg.token, topic: PKG, revoke: reg.revoke });
    expect(renewed.status).toBe(200);
    expect((await post("/v1/register", { fcm_token: fcmToken(), topic: PKG, revoke: reg.revoke })).status).toBe(403);
    expect((await post("/v1/register", { fcm_token: reg.token, topic: PKG, credential: reg.credential })).status).toBe(400);
  });

  it("validates FCM bodies strictly", async () => {
    const token = fcmToken();
    const challenge = await challengeFor(token);
    const base = { fcm_token: token, topic: PKG, challenge };
    for (const body of [
      { ...base, voip_token: null }, // one FCM token takes both kinds
      { ...base, apns_token: apnsToken() }, // both platforms at once
      { ...base, fcm_token: "short" },
      { ...base, fcm_token: `${token}!` },
      { ...base, fcm_token: "a".repeat(513) },
      { ...base, topic: "not a package" },
      { ...base, tag: "x" },
      { ...base, extra: 1 },
    ]) {
      expect((await post("/v1/register", body)).status).toBe(400);
    }
    expect((await post("/v1/challenge", { fcm_token: token, apns_token: apnsToken(), topic: PKG })).status).toBe(400);
    expect((await post("/v1/challenge", { fcm_token: token, topic: PKG, voip_token: null })).status).toBe(400);
  });

  it("Android packages and iOS topics are separate allowlists", async () => {
    const token = fcmToken();
    expect((await post("/v1/challenge", { fcm_token: token, topic: IOS_TOPIC })).status).toBe(403);
    expect((await post("/v1/challenge", { apns_token: apnsToken(), topic: PKG })).status).toBe(403);
    expect((await post("/v1/challenge", { fcm_token: token, topic: PKG }, { ALLOWED_FCM_PACKAGES: "" })).status).toBe(403);
    expect(seen).toHaveLength(0);
    // A credential for a package taken off the list stops working.
    const reg = await registerAndroid();
    expect((await credWake(reg.credential, "message", { ALLOWED_FCM_PACKAGES: "com.other.app" })).status).toBe(403);
  });

  it("the longest FCM token still makes a credential the gateway and a skwod accept", async () => {
    const reg = await registerAndroid({ tag: "T".repeat(32) }, `${randomChars(22)}:${randomChars(489)}`);
    expect(reg.token).toHaveLength(512);
    expect(reg.credential).toMatch(CREDENTIAL_RE);
    // The server stores at most 2048 characters (server/src/push.rs valid_wake_credential).
    expect(reg.credential.length).toBeLessThanOrEqual(2048);
    expect(JSON.stringify({ credential: reg.credential, kind: "message" }).length).toBeLessThan(MAX_BODY_BYTES);
    expect((await credWake(reg.credential)).status).toBe(202);
  });

  it("an APNs credential minted before Android opens unchanged, as APNs", async () => {
    // What every credential minted so far looks like inside: no "p".
    const minted = await mintCredential(SECRET, { apns: apnsToken(), voip: null, topic: IOS_TOPIC }, 86_400);
    const opened = await openCredential(SECRET, minted.credential);
    expect(opened?.platform).toBe("apns");
    expect((await credWake(minted.credential)).status).toBe(202);
    expect(apnsSends()).toHaveLength(1);
    expect(fcmSends()).toHaveLength(0);
  });
});

describe("FCM error mapping", () => {
  it.each([
    ["UNREGISTERED", 404, fcmError(404, "UNREGISTERED", { status: "NOT_FOUND" }), "gone"],
    ["INVALID_ARGUMENT (the token, documented message)", 400, fcmError(400, "INVALID_ARGUMENT", { message: "The registration token is not a valid FCM registration token" }), "gone"],
    [
      "INVALID_ARGUMENT (field violation on message.token)",
      400,
      fcmError(400, "INVALID_ARGUMENT", { details: [{ "@type": "type.googleapis.com/google.rpc.BadRequest", fieldViolations: [{ field: "message.token", description: "bad" }] }] }),
      "gone",
    ],
    [
      "INVALID_ARGUMENT (a payload field: our bug, keep the registration)",
      400,
      fcmError(400, null, {
        status: "INVALID_ARGUMENT",
        message: "Invalid value at 'message.data[0].value' (TYPE_STRING), 12",
        details: [{ "@type": "type.googleapis.com/google.rpc.BadRequest", fieldViolations: [{ field: "message.data[0].value", description: "x" }] }],
      }),
      "upstream",
    ],
    ["INVALID_ARGUMENT without saying what", 400, fcmError(400, "INVALID_ARGUMENT", { message: "Request contains an invalid argument." }), "upstream"],
    ["a bare 404 (wrong project id)", 404, fcmError(404, null, { status: "NOT_FOUND" }), "upstream"],
    ["SENDER_ID_MISMATCH (our configuration)", 403, fcmError(403, "SENDER_ID_MISMATCH", { status: "PERMISSION_DENIED" }), "upstream"],
    ["QUOTA_EXCEEDED", 429, fcmError(429, "QUOTA_EXCEEDED", { status: "RESOURCE_EXHAUSTED" }), "upstream"],
    ["UNAVAILABLE", 503, fcmError(503, "UNAVAILABLE"), "upstream"],
    ["INTERNAL", 500, fcmError(500, "INTERNAL"), "upstream"],
  ])("%s -> %s", async (_name, status, respond, outcome) => {
    const res = respond();
    expect(mapFcmError(status, await res.json()).outcome).toBe(outcome);
  });

  it("UNREGISTERED: 410 to the skwod, then answered from the dead mark for both kinds", async () => {
    const reg = await registerAndroid();
    respondFcm = fcmError(404, "UNREGISTERED", { status: "NOT_FOUND" });
    const before = fcmSends().length;
    expect((await credWake(reg.credential)).status).toBe(410);
    expect((await credWake(reg.credential, "call")).status).toBe(410);
    expect(fcmSends().length).toBe(before + 1);
    // A dead token consumed no budget: the credential's burst row is gone again.
    const hits = await runInDurableObject(baseEnv.RATE_LIMITER.get(baseEnv.RATE_LIMITER.idFromName("global")), (_i, state) =>
      state.storage.sql.exec("SELECT * FROM hits").toArray(),
    );
    expect(hits).toHaveLength(0);
  });

  it("an invalid token at /v1/challenge is 410 and is not asked about again for ten minutes", async () => {
    respondFcm = fcmError(400, "INVALID_ARGUMENT", { message: "The registration token is not a valid FCM registration token" });
    const token = fcmToken();
    expect((await post("/v1/challenge", { fcm_token: token, topic: PKG })).status).toBe(410);
    expect((await post("/v1/challenge", { fcm_token: token, topic: PKG })).status).toBe(410);
    expect(fcmSends()).toHaveLength(1);
  });

  it("a payload rejection keeps the registration: 503, and the next wake goes out", async () => {
    const reg = await registerAndroid();
    respondFcm = fcmError(400, null, {
      status: "INVALID_ARGUMENT",
      details: [{ "@type": "type.googleapis.com/google.rpc.BadRequest", fieldViolations: [{ field: "message.android.ttl" }] }],
    });
    expect((await credWake(reg.credential, "call")).status).toBe(503);
    respondFcm = () => Response.json({ name: "ok" });
    expect((await credWake(reg.credential, "message")).status).toBe(202);
  });

  it("QUOTA_EXCEEDED backs FCM off (Retry-After honoured, at least a minute) without touching APNs", async () => {
    const a = await registerAndroid();
    const b = await registerAndroid();
    respondFcm = fcmError(429, "QUOTA_EXCEEDED", { status: "RESOURCE_EXHAUSTED", headers: { "retry-after": "120" } });
    const refused = await credWake(a.credential);
    expect(refused.status).toBe(503);
    expect(Number(refused.headers.get("retry-after"))).toBeGreaterThanOrEqual(119);
    respondFcm = () => Response.json({ name: "ok" });
    const sendsBefore = fcmSends().length;
    // Backing off: Google is not asked at all, for any Android device.
    const later = await credWake(b.credential, "call");
    expect(later.status).toBe(503);
    expect(Number(later.headers.get("retry-after"))).toBeGreaterThan(0);
    expect(fcmSends().length).toBe(sendsBefore);
    // iOS carries on.
    const apns = await mintCredential(SECRET, { apns: apnsToken(), voip: null, topic: IOS_TOPIC }, 86_400);
    expect((await credWake(apns.credential)).status).toBe(202);
    expect(apnsSends()).toHaveLength(1);
  });

  it("while backing off, a challenge or wake spends no budget: refused before the limiter", async () => {
    const reg = await registerAndroid();
    const limiter = baseEnv.RATE_LIMITER.get(baseEnv.RATE_LIMITER.idFromName("global"));
    const rows = () =>
      runInDurableObject(limiter, (_i, state) => ({
        hits: state.storage.sql.exec("SELECT count(*) AS n FROM hits").one()["n"],
        mints: state.storage.sql.exec("SELECT count(*) AS n FROM mints").one()["n"],
        pending: state.storage.sql.exec("SELECT count(*) AS n FROM pending").one()["n"],
      }));
    respondFcm = fcmError(429, "QUOTA_EXCEEDED", { status: "RESOURCE_EXHAUSTED" });
    expect((await credWake(reg.credential, "call")).status).toBe(503);
    const counted = await rows();
    for (let i = 0; i < 5; i++) {
      expect((await post("/v1/challenge", { fcm_token: fcmToken(), topic: PKG })).status).toBe(503);
      expect((await credWake(reg.credential, "call")).status).toBe(503);
    }
    expect(await rows()).toEqual(counted);
  });

  it("QUOTA_EXCEEDED for one device's rate does not back off everyone else", async () => {
    const a = await registerAndroid();
    const b = await registerAndroid();
    respondFcm = (req) =>
      (sentMessage(req)["token"] === a.token
        ? fcmError(429, "QUOTA_EXCEEDED", {
            message: "Device message rate exceeded.",
            details: [{ "@type": "type.googleapis.com/google.rpc.QuotaFailure", violations: [{ subject: "device", description: "Device message rate exceeded." }] }],
          })
        : () => Response.json({ name: "ok" }))();
    expect((await credWake(a.credential)).status).toBe(503);
    expect((await credWake(b.credential)).status).toBe(202);
  });

  it("UNAVAILABLE: the skwod's immediate retry of a call still reaches FCM; then exponential from a second, or Retry-After", async () => {
    const reg = await registerAndroid();
    respondFcm = fcmError(503, "UNAVAILABLE");
    const before = fcmSends().length;
    const first = await credWake(reg.credential, "call");
    expect(first.status).toBe(503);
    // No window after one outage failure without Retry-After: the retry (0.3-0.9 s later) is sent.
    expect(first.headers.get("retry-after")).toBeNull();
    respondFcm = () => Response.json({ name: "ok" });
    expect((await credWake(reg.credential, "call")).status).toBe(202);
    expect(fcmSends().length).toBe(before + 2);

    // Two failures in a row: one second.
    resetFcmState();
    respondFcm = fcmError(500, "INTERNAL");
    expect((await credWake(reg.credential, "call")).status).toBe(503);
    const second = await credWake(reg.credential, "call");
    expect(second.headers.get("retry-after")).toBe("1");

    resetFcmState();
    respondFcm = fcmError(503, "UNAVAILABLE", { headers: { "retry-after": "30" } });
    // Google's Retry-After opens the window even on the first failure.
    const asked = await credWake(reg.credential, "call");
    expect(Number(asked.headers.get("retry-after"))).toBeGreaterThanOrEqual(29);
  });

  it("a transport failure is 503 and changes nothing", async () => {
    const reg = await registerAndroid();
    respondFcm = () => {
      throw new Error("connect failed");
    };
    expect((await credWake(reg.credential, "call")).status).toBe(503);
    respondFcm = () => Response.json({ name: "ok" });
    expect((await credWake(reg.credential, "message")).status).toBe(202);
  });
});

describe("one provider's failure never reaches the other", () => {
  it("no FCM service account: Android routes 503, iOS works", async () => {
    for (const broken of [undefined, "", "not json", JSON.stringify({ project_id: PROJECT })]) {
      const env = { FCM_SERVICE_ACCOUNT_JSON: broken as string };
      expect((await post("/v1/challenge", { fcm_token: fcmToken(), topic: PKG }, env)).status).toBe(503);
      expect((await post("/v1/challenge", { apns_token: apnsToken(), topic: IOS_TOPIC }, env)).status).toBe(202);
    }
    const reg = await registerAndroid();
    expect((await credWake(reg.credential, "message", { FCM_SERVICE_ACCOUNT_JSON: "" })).status).toBe(503);
    expect(fcmSends()).toHaveLength(1); // only the challenge of the registration
  });

  it("no APNs key: iOS routes 503, Android works", async () => {
    const noApns = { APNS_KEY_P8: "", APNS_KEY_ID: "", APNS_TEAM_ID: "" };
    expect((await post("/v1/challenge", { apns_token: apnsToken(), topic: IOS_TOPIC }, noApns)).status).toBe(503);
    const token = fcmToken();
    const challenge = await challengeFor(token, noApns);
    const res = await post("/v1/register", { fcm_token: token, topic: PKG, challenge }, noApns);
    expect(res.status).toBe(200);
    const { credential } = (await res.json()) as { credential: string };
    expect((await credWake(credential, "call", noApns)).status).toBe(202);
    expect(apnsSends()).toHaveLength(0);
  });

  it("Google's token endpoint down: Android 503, iOS 202", async () => {
    respondOAuth = () => new Response("down", { status: 500 });
    expect((await post("/v1/challenge", { fcm_token: fcmToken(), topic: PKG })).status).toBe(503);
    const apns = await mintCredential(SECRET, { apns: apnsToken(), voip: null, topic: IOS_TOPIC }, 86_400);
    expect((await credWake(apns.credential)).status).toBe(202);
  });
});

describe("rate limits and revocation, as for APNs", () => {
  it("the same budgets: message burst per credential, calls per minute, counted apart", async () => {
    const reg = await registerAndroid();
    expect((await credWake(reg.credential, "message")).status).toBe(202);
    expect((await credWake(reg.credential, "message")).status).toBe(429);
    // Calls have their own rows: a message burst never blocks a ring.
    for (let i = 0; i < 6; i++) expect((await credWake(reg.credential, "call")).status).toBe(202);
    const seventh = await credWake(reg.credential, "call");
    expect(seventh.status).toBe(429);
    expect(Number(seventh.headers.get("retry-after"))).toBeGreaterThan(0);
  });

  it("one outstanding challenge per FCM token: asking again sends nothing", async () => {
    const token = fcmToken();
    await challengeFor(token);
    // Outstanding and unused: 202, nothing sent.
    expect((await post("/v1/challenge", { fcm_token: token, topic: PKG })).status).toBe(202);
    expect(fcmSends()).toHaveLength(1);
  });

  it("/v1/revoke ends one credential: its wakes answer 410", async () => {
    const reg = await registerAndroid();
    const other = await registerAndroid({}, reg.token);
    expect((await post("/v1/revoke", { revoke: reg.revoke })).status).toBe(200);
    expect((await credWake(reg.credential)).status).toBe(410);
    expect((await credWake(reg.credential, "call")).status).toBe(410);
    expect((await credWake(other.credential)).status).toBe(202);
  });

  it("/v1/revoke-all with fcm_token ends every credential of that token, and only those", async () => {
    const a = await registerAndroid();
    const b = await registerAndroid({}, a.token);
    const elsewhere = await registerAndroid();
    const apns = await mintCredential(SECRET, { apns: apnsToken(), voip: null, topic: IOS_TOPIC }, 86_400);
    // Proof by a revoke token of a live credential of this very token…
    expect((await post("/v1/revoke-all", { fcm_token: a.token, topic: PKG, revoke: elsewhere.revoke })).status).toBe(403);
    expect((await post("/v1/revoke-all", { fcm_token: a.token, topic: PKG, revoke: b.revoke })).status).toBe(200);
    expect((await credWake(a.credential)).status).toBe(410);
    expect((await credWake(b.credential, "call")).status).toBe(410);
    expect((await credWake(elsewhere.credential)).status).toBe(202);
    expect((await credWake(apns.credential)).status).toBe(202);
    // …or by a fresh challenge; a new registration afterwards works.
    const challenge = await challengeFor(a.token);
    const again = await post("/v1/register", { fcm_token: a.token, topic: PKG, challenge });
    expect(again.status).toBe(200);
    expect((await credWake(((await again.json()) as { credential: string }).credential)).status).toBe(202);
  });
});

describe("logging", () => {
  it("logs nothing on FCM success and failure paths", async () => {
    const spies = (["log", "info", "warn", "error", "debug", "trace"] as const).map((m) => vi.spyOn(console, m));
    const reg = await registerAndroid({ tag: TAG });
    await credWake(reg.credential, "call");
    respondFcm = fcmError(500, "INTERNAL");
    await credWake(reg.credential, "call");
    resetFcmState();
    respondFcm = () => {
      throw new Error(`connect failed for ${reg.token}`);
    };
    await credWake(reg.credential, "call");
    respondOAuth = () => new Response("x", { status: 500 });
    resetFcmState();
    await post("/v1/challenge", { fcm_token: fcmToken(), topic: PKG });
    for (const spy of spies) expect(spy).not.toHaveBeenCalled();
  });
});
