"""The Buzz mobile `/api/goose` compat surface: the Builderlab-style account
API the Buzz mobile app speaks, as thin routes over the NIP-FA adapter's own
login, session, identity-key and assertion services.

Nothing here derives a key, mints a token or checks a credential itself: every
route translates the app's request and response shapes and calls the adapter,
so each refusal /nip-fa makes is made here too. docs/api-goose-compat.md maps
each route to the service behind it.

Credentials are never logged: not the session credential, the login code, the
PKCE verifier, the NIP-98 proof or a key. mPass IDs are."""

import base64
import logging
from typing import Protocol

from fastapi import APIRouter
from starlette.datastructures import Headers
from starlette.requests import Request
from starlette.responses import Response

from .bodies import RequestTooLarge, read_body_within
from .config import GooseCompatConfig
from .goose_validation import is_empty_object_body, parse_goose_exchange, parse_goose_login
from .identities import KeyIssuance, KeyIssuanceStatus
from .identity_keys import NostrKeypair
from .responses import (
    adapter_json,
    denial,
    invalid_request,
    key_refusal,
    no_content,
    request_too_large,
    session_required,
)
from .routes import GOOSE_ASSERTIONS_ROUTE, GOOSE_ROUTE_PREFIX
from .sessions import Session, SessionLookup, rfc3339

logger = logging.getLogger(__name__)

GOOSE_FLOW_TAG = "goose"
SESSION_CREDENTIAL_HEADER = "x-bb-session-credential"
PROOF_HEADER = "authorization"
PLATFORM_BACKUP_ID = "platform-custody"
MAX_GOOSE_BODY_BYTES = 4096


class GooseBackend(Protocol):
    """What the compat routes need from NipFaAdapter."""

    async def begin_login(self, bridge_data: dict) -> Response: ...

    async def redeem_login_code(
        self, code: str, handoff_secret: str, flow: str
    ) -> tuple[str, Session] | Response: ...

    async def authenticate_token(self, token: str) -> tuple[SessionLookup | None, Response | None]: ...

    async def end_session(self, token: str) -> Session | None: ...

    async def identity_key(self, lookup: SessionLookup) -> KeyIssuance: ...

    async def bound_key(self, lookup: SessionLookup) -> KeyIssuance: ...

    async def assert_for_session(
        self, lookup: SessionLookup, request: Request, proof_header: str, assertions_url: str
    ) -> Response: ...


def _single_session_credential(headers: Headers) -> tuple[str | None, Response | None]:
    values = headers.getlist(SESSION_CREDENTIAL_HEADER)
    if not values:
        return None, session_required()
    if len(values) > 1:
        return None, invalid_request()
    credential = values[0].strip()
    if not credential:
        return None, session_required()
    return credential, None


def account_view(session: Session) -> dict:
    view: dict = {"subject": session.identity.sub, "expires_at": rfc3339(session.expires_at)}
    if session.identity.email:
        view["email"] = session.identity.email
    return view


def _b64url_secret(keypair: NostrKeypair) -> str:
    raw = bytes.fromhex(keypair.secret_key_hex)
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def recovery_view(keypair: NostrKeypair) -> dict:
    """The platform-held key as the app's single recovered backup. The app
    derives the public key from `secret_key` and checks it against
    `nostr_pubkey` before storing anything."""
    backup = {
        "backup_id": PLATFORM_BACKUP_ID,
        "nostr_pubkey": keypair.pubkey_hex,
        "secret_key": _b64url_secret(keypair),
    }
    return {"backups": [backup], "failed_backup_ids": []}


def _issued(issuance: KeyIssuance) -> NostrKeypair | Response:
    if issuance.status is KeyIssuanceStatus.ISSUED:
        return issuance.keypair
    return key_refusal(issuance.status)


async def _empty_object_denial(request: Request) -> Response | None:
    if "content-encoding" in request.headers:
        return invalid_request()
    try:
        raw = await read_body_within(request, MAX_GOOSE_BODY_BYTES)
    except RequestTooLarge:
        return request_too_large()
    return None if is_empty_object_body(raw) else invalid_request()


class GooseRoutes:
    def __init__(self, backend: GooseBackend, config: GooseCompatConfig):
        self._backend = backend
        self._config = config
        self.router = self._build_router()

    def _build_router(self) -> APIRouter:
        router = APIRouter(prefix=GOOSE_ROUTE_PREFIX)
        router.add_api_route("/v1/auth/login", self.start_login, methods=["GET"])
        router.add_api_route("/v1/auth/login/exchange", self.exchange_code, methods=["POST"])
        router.add_api_route("/v1/auth/me", self.me, methods=["GET"])
        router.add_api_route("/v1/auth/logout", self.logout, methods=["POST"])
        router.add_api_route("/v1/buzz/nostr-identities/current", self.current_identity, methods=["POST"])
        router.add_api_route(GOOSE_ASSERTIONS_ROUTE, self.issue_assertion, methods=["POST"])
        router.add_api_route("/v1/buzz/nsec-backups/recovery", self.recover_key, methods=["POST"])
        router.add_api_route("/v1/buzz/nsec-backups/status", self.backup_status, methods=["POST"])
        return router

    async def _authenticate(self, headers: Headers) -> tuple[SessionLookup | None, Response | None]:
        credential, refusal = _single_session_credential(headers)
        if refusal is not None:
            return None, refusal
        return await self._backend.authenticate_token(credential)

    async def start_login(self, request: Request) -> Response:
        login = parse_goose_login(request.query_params.multi_items(), self._config.callback_uri)
        if login is None:
            logger.debug("goose: login start refused; returnTo, state or PKCE challenge is not acceptable")
            return invalid_request()
        return await self._backend.begin_login({
            "flow": GOOSE_FLOW_TAG,
            "return_to": self._config.callback_uri,
            "handoff_challenge": login.handoff_challenge,
            "state": login.state,
        })

    async def exchange_code(self, request: Request) -> Response:
        if "content-encoding" in request.headers:
            return invalid_request()
        try:
            raw = await read_body_within(request, MAX_GOOSE_BODY_BYTES)
        except RequestTooLarge:
            return request_too_large()
        exchange = parse_goose_exchange(raw)
        if exchange is None:
            return invalid_request()
        opened = await self._backend.redeem_login_code(exchange.code, exchange.code_verifier, GOOSE_FLOW_TAG)
        if isinstance(opened, Response):
            return opened
        credential, session = opened
        return adapter_json({"session_credential": credential, "expires_at": rfc3339(session.expires_at)})

    async def me(self, request: Request) -> Response:
        lookup, refusal = await self._authenticate(request.headers)
        if refusal is not None:
            return refusal
        return adapter_json(account_view(lookup.session))

    async def logout(self, request: Request) -> Response:
        """Ends this credential's session on sign-out. No revalidation and no
        body: an unknown or already-ended session is the same `204`, so the
        answer never says whether a credential was live."""
        credential, refusal = _single_session_credential(request.headers)
        if refusal is not None:
            return refusal
        ended = await self._backend.end_session(credential)
        if ended is not None:
            logger.info("goose: session ended on sign-out mpass_id=%s", ended.identity.sub)
        return no_content()

    async def current_identity(self, request: Request) -> Response:
        lookup, refusal = await self._authenticate(request.headers)
        if refusal is not None:
            return refusal
        refusal = await _empty_object_denial(request)
        if refusal is not None:
            return refusal
        keypair = _issued(await self._backend.bound_key(lookup))
        if isinstance(keypair, Response):
            return keypair
        return adapter_json({"identity": {"pubkey_hex": keypair.pubkey_hex}})

    async def issue_assertion(self, request: Request) -> Response:
        lookup, refusal = await self._authenticate(request.headers)
        if refusal is not None:
            return refusal
        return await self._backend.assert_for_session(
            lookup, request, PROOF_HEADER, self._config.assertions_url
        )

    async def recover_key(self, request: Request) -> Response:
        lookup, refusal = await self._authenticate(request.headers)
        if refusal is not None:
            return refusal
        refusal = await _empty_object_denial(request)
        if refusal is not None:
            return refusal
        keypair = _issued(await self._backend.identity_key(lookup))
        if isinstance(keypair, Response):
            return keypair
        logger.info("goose: key recovered mpass_id=%s", lookup.session.identity.sub)
        return adapter_json(recovery_view(keypair))

    async def backup_status(self, request: Request) -> Response:
        """No managed backups: the platform holds the key, so the app's backup
        upload settles on this 404 and never sends a key here."""
        return denial(404, "not_found")
