import type { RateLimiter } from "./ratelimit";

export interface Env {
  RATE_LIMITER: DurableObjectNamespace<RateLimiter>;

  // [vars]
  ALLOWED_TOPICS?: string;
  APNS_HOST?: string;
  APNS_SANDBOX_HOST?: string;
  /** "1" lets APNS_HOST / APNS_SANDBOX_HOST replace Apple's hosts. Set by the tests only; never in production. */
  APNS_TEST_ENDPOINTS?: string;
  RL_MESSAGE_BURST?: string;
  RL_MESSAGE_BURST_WINDOW_S?: string;
  RL_MESSAGE_PER_10MIN?: string;
  RL_MESSAGE_PER_HOUR?: string;
  RL_CALL_PER_MINUTE?: string;
  RL_GLOBAL_PER_MINUTE?: string;
  /** Registrations (credentials minted) per proven APNs token per day. */
  RL_REGISTER_PER_DAY?: string;
  /** Per-device ceilings, shared by every credential and raw wake for one token. */
  RL_DEST_MESSAGE_FACTOR?: string;
  RL_DEST_CALL_PER_MINUTE?: string;
  /** Rings per VoIP token per hour, across every credential naming it and the raw path. */
  RL_DEST_CALL_PER_HOUR?: string;
  /** Registration challenges pushed per APNs token. */
  RL_CHALLENGE_PER_10MIN?: string;
  RL_CHALLENGE_PER_DAY?: string;
  /** Outstanding credentials per APNs token before the oldest is evicted. */
  LIVE_CREDENTIALS_PER_TOKEN?: string;
  /** Lifetime of a wake credential, in days. */
  CRED_TTL_DAYS?: string;
  /** Requests per minute from one source address: `/v1/wake`, and the device routes together. "0" = off. */
  RL_SOURCE_WAKE_PER_MINUTE?: string;
  RL_SOURCE_DEVICE_PER_MINUTE?: string;
  /** "1" accepts the legacy raw-token wake shape (audit M9). Anything else, or unset, refuses it with 410. */
  LEGACY_RAW_WAKES?: string;
  /** Comma-separated Android package names FCM registrations may name. Empty: Android refused. */
  ALLOWED_FCM_PACKAGES?: string;
  /** Tests only: FCM's origin and Google's OAuth2 token endpoint, honoured only with FCM_TEST_ENDPOINTS = "1". */
  FCM_HOST?: string;
  FCM_OAUTH_URL?: string;
  /** "1" lets FCM_HOST / FCM_OAUTH_URL replace Google's hosts. Set by the tests only; never in production. */
  FCM_TEST_ENDPOINTS?: string;

  // secrets
  APNS_KEY_P8?: string;
  APNS_KEY_ID?: string;
  APNS_TEAM_ID?: string;
  /** Keys every stored row (>= 16 characters). REQUIRED: without it every route but /health answers 503. */
  RATE_KEY_SALT?: string;
  /** Seals wake credentials (>= 32 characters). Without it the credential routes answer 503. */
  WAKE_CRED_SECRET?: string;
  /**
   * The Google service-account key file (JSON) of the Firebase project, for FCM HTTP v1. Only
   * `project_id`, `client_email`, `private_key` and `private_key_id` are read. Without it (or
   * with one that does not parse) Android routes answer 503; APNs is unaffected.
   */
  FCM_SERVICE_ACCOUNT_JSON?: string;
}
