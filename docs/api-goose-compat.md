# Buzz mobile compat API (`/api/goose`)

The Buzz mobile app signs in to a Builderlab-style account API under
`/api/goose`. This service serves that API as thin routes over the NIP-FA
adapter's own services, so the mobile fork can sign in with mPass and receive
its platform-held Nostr key without patching its account client.

- Code: `nip_fa/goose_routes.py` (routes), `nip_fa/goose_validation.py`
  (request validation), shared cores in `nip_fa/adapter.py`.
- Contract source: `Pressingly/buzz-mobile` branch `foss-main` at
  `cd51c5366aea8db09b983b2730a453ac8d4c58f8`. The shapes below were read from
  that commit; `tests/fixtures/buzz_mobile_goose_contract.json` pins them and
  `tests/test_goose_compat.py` checks every route against it.
- No route here derives a key, mints a token or checks a credential on its
  own. Each calls the same adapter method `/nip-fa` calls, so every `/nip-fa`
  refusal applies here too.

## Configuration

| Variable | Default | Meaning |
|----------|---------|---------|
| `BUZZ_MOBILE_COMPAT_ENABLED` | off | Mounts `/api/goose`. Read only with `BUZZ_ADAPTER_ENABLED` on, like the other Buzz flags. Empty, `false`, `0` or `no` is off; `true`, `1` or `yes` is on; anything else refuses to start. With it off, or the adapter off, every `/api/goose` path is `404`. |
| `BUZZ_MOBILE_CALLBACK_URI` | none | Required with the flag on. The one return address login accepts, compared byte for byte: an RFC 8252 section 7.1 private-use URI, a lowercase reverse-DNS scheme (it contains a dot) and a single-slash path, no authority (so no userinfo), no query, no fragment. It must equal the app build's `<BUZZ_AUTH_CALLBACK_SCHEME>:/auth/callback`. Missing or malformed refuses to start. |
| `BUZZ_ADAPTER_PUBLIC_ORIGIN` | `MPASS_CALLBACK_URL` origin | Existing adapter setting. The NIP-98 `u` tag on assertions must be `<origin>/api/goose/v1/buzz/identity/assertions`, so the app's `BUZZ_BUILDERLAB_URL` must be this origin. |

Every other adapter setting (`BUZZ_RELAY_URLS`, session and assertion TTLs,
revocation) applies to both surfaces unchanged.

## Authentication

- **Session credential**: the app sends the adapter session token in
  `X-BB-Session-Credential`. It is the same token `/nip-fa` returns as
  `session_token` and accepts as `Authorization: Bearer`, looked up by the
  same session service: hourly IdP revalidation with the corporate-ID gate,
  revocation tombstones, expiry. `Authorization: Bearer` is not read here.
- **NIP-98 proof** (assertions only): `Authorization: Nostr <base64 event>`,
  verified by the same verifier as `/nip-fa`'s `Nostr-Authorization`, against
  the `/api/goose` assertion URL.
- Header refusals: no credential or an empty one is `401 session_required`; a
  repeated credential header is `400 invalid_request`; an unknown token is
  `401 session_required`; an ended or revoked session is `401 session_expired`.

Every response carries `Cache-Control: no-store`. Errors are
`{"error": "<code>"}`.

## Routes

| Method, path | Request | Success | Backing service | Refusals |
|---|---|---|---|---|
| `GET /api/goose/v1/auth/login` | Query `returnTo`, `state`, `code_challenge`, `code_challenge_method`, each exactly once; `type` and `product` ignored | `302` to the mPass hosted login, same as `/nip-fa/v1/login/start` | `NipFaAdapter.begin_login` with flow `goose` | `400 invalid_request` (never a redirect) when `returnTo` is not `BUZZ_MOBILE_CALLBACK_URI`, `state` is not 43 base64url characters, the method is not `S256`, or the challenge is not a 43-character base64url SHA-256 |
| mPass callback (existing `/mpass-callback`) | | `302` to `<callback>?code=<code>&state=<state>` | `NipFaAdapter.complete_login`: mPass id keying, email-verification refusal, corporate-ID gate, single-use sealed code, 120 s TTL | `302` to `<callback>?error=<code>&state=<state>`: `access_denied` (corporate ID, unverified email), `server_error`, `temporarily_unavailable`. No `error_description`: the app drops a callback carrying any parameter but `code`, `state` and `error` |
| `POST /api/goose/v1/auth/login/exchange` | JSON `{code, code_verifier}`, exactly these fields; verifier per RFC 7636 (43 to 128 unreserved characters) | `{session_credential, expires_at}` (RFC 3339 UTC) | `NipFaAdapter.redeem_login_code`: burns the code, checks it was issued by `/api/goose`, the tombstone, and `BASE64URL(SHA256(code_verifier)) == code_challenge` | `400 invalid_request` (unknown, reused, expired, wrong verifier, revoked, issued by `/nip-fa`, malformed body), `413 request_too_large` |
| `GET /api/goose/v1/auth/me` | Session credential | `{subject, expires_at, email?}`; `subject` is the mPass id, `expires_at` equals the exchange's | `NipFaAdapter.authenticate_token`, as `/nip-fa/v1/session` | `401` |
| `POST /api/goose/v1/auth/logout` | Session credential; no body | `204`, empty body | `NipFaAdapter.end_session`: deletes only this credential's session, with no IdP revalidation, so the same token stops working on `/nip-fa` too. The subject's other sessions, its key binding and its revocation state are untouched, and the Cognito refresh token is not revoked (it is dropped with the session) | `401 session_required` (no or empty credential), `400 invalid_request` (repeated header). An unknown or already-ended credential is also `204`, so the answer never says whether a credential was live |
| `POST /api/goose/v1/buzz/nostr-identities/current` | Session credential, body `{}` | `{identity: {pubkey_hex}}` | `NipFaAdapter.bound_key`: the derived key, bound on first use, as the assertion route binds it | `401`; `400` for a body other than `{}`; `403 authorization_denied` (revoked), `403 binding_mismatch`; `503 issuance_unavailable` (store down or IdP revalidation unavailable) |
| `POST /api/goose/v1/buzz/identity/assertions` | Session credential, NIP-98 proof in `Authorization`, JSON `{relay_url, nostr_pubkey}` | `{assertion, nostr_pubkey, expires_at}` (`expires_at` integer seconds) | `NipFaAdapter.assert_for_session`, the `/nip-fa/v1/identity/assertions` pipeline: revalidation gate, shared per-session rate limit, proof, relay allowlist, binding | As `/nip-fa`: `400`, `401`, `403 invalid_proof`, `403 authorization_denied`, `403 binding_mismatch`, `413`, `429 rate_limited`, `503` |
| `POST /api/goose/v1/buzz/nsec-backups/recovery` | Session credential, body `{}` | `{backups: [{backup_id: "platform-custody", nostr_pubkey, secret_key}], failed_backup_ids: []}`; `secret_key` is the 32-byte key as unpadded base64url (43 characters) | `NipFaAdapter.identity_key`, exactly the auth and gates of `GET /nip-fa/v1/identity/key` | As the key route: `401`, `403`, `503`; `400` for a body other than `{}` |
| `POST /api/goose/v1/buzz/nsec-backups/status` | Any | `404 {"error": "not_found"}` | None | The platform holds the key, so there are no managed backups. The app's backup upload settles on this `404` and never sends a key |

### Login flow

1. App opens the system browser (ASWebAuthenticationSession on iOS, Custom
   Tabs on Android) at `GET /api/goose/v1/auth/login?...`.
2. The adapter parks `{flow: "goose", return_to, handoff_challenge, state}` and
   redirects to mPass; the existing `/mpass-callback` resumes it.
3. On success the browser lands on `<callback>?code=...&state=...`. The app
   checks `state` and exchanges `code` with its PKCE verifier.
4. The app calls `me`, then `nostr-identities/current`, then
   `nsec-backups/recovery` when the key is not on the device, then requests
   relay assertions.
5. On sign-out the app first sends its push stops, still authenticated with
   the session, then calls `logout` once. That call is best effort: the app
   does not follow a redirect and ignores the status
   (`lib/shared/hosted/builderlab_account.dart:599-625`).

### `nostr-identities/current` never answers `identity: null`

At the pinned commit, an organization build that sees `identity: null` makes
its own key and expects the first assertion to bind it
(`lib/organization_app_entry.dart:103-110`). The platform derives the key
instead, so a client-made key would be refused as `binding_mismatch` forever.
The route therefore binds the derived key on first call and always returns it;
the app then restores it through `nsec-backups/recovery`.

## Not supported

| Path | Used by | Here |
|------|---------|------|
| `/auth/native` | public (hosted) builds' sign-in page | not served: the mobile fork must be an internal (organization) build, whose login goes to `/api/goose/v1/auth/login` |
| `/v1/buzz/known-communities/{list,add,remove}`, `/v1/buzz/communities`, `/v1/buzz/communities/joined` | hosted community lists | `404` |
| `/v1/buzz/nostr-identities/verify` | hosted identity recovery | `404` |
| `/v1/buzz/nsec-backups/*` uploads | hosted and organization backups | `404`; `status` answers `404` first, so the app never uploads |
| `/v3/beekeeper/*` | remote agents | `404`; the fork turns remote agents off (`BUZZ_REMOTE_AGENTS`) |
| Loopback `returnTo` | desktop | refused here; desktop uses `/nip-fa` |
| `account_status` in `me` | hosted account setup | never sent |
| `Origin` and cookies | sent by the app | ignored |

## Notes for the mobile fork

- iOS `BuzzBrowserAuthBridge.allowsLogin` (`ios/Runner/BuzzBrowserAuthBridge.swift:86-100`)
  starts an internal build's login only on the host of its own
  `BUZZ_BUILDERLAB_URL` dart-define (read from `DART_DEFINES` through
  `Info.plist`), at `/api/goose/v1/auth/login`.
- The build's `BUZZ_BUILDERLAB_URL` must be the adapter's public origin, with
  no path or port, and `BUZZ_AUTH_CALLBACK_SCHEME` must match
  `BUZZ_MOBILE_CALLBACK_URI`.
- The iOS notification extension calls `nostr-identities/current` and
  `identity/assertions` itself with the shared session credential. Both are
  served.
