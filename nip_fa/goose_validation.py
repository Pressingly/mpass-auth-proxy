"""Pure request validation for the Buzz mobile `/api/goose` compat surface.

The mobile app signs in the way it signs in to a Builderlab tenant: OAuth 2.0
authorization code with PKCE, returning to a private-use URI scheme (RFC 8252
section 7.1) instead of the NIP-FA loopback callback."""

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from .bodies import strict_json_loads
from .validation import SUPPORTED_CHALLENGE_METHOD, is_sha256_challenge

EXCHANGE_FIELDS = frozenset({"code", "code_verifier"})
CALLBACK_PARAMS = frozenset({"code", "state", "error"})

_PRIVATE_USE_SCHEME_PATTERN = re.compile(r"[a-z][a-z0-9+-]*(?:\.[a-z0-9+-]+)+")
_CALLBACK_PATH_PATTERN = re.compile(r"/(?!/)[A-Za-z0-9._~!$&'()*+,;=:@/%-]*")
_STATE_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")
_PKCE_VERIFIER_PATTERN = re.compile(r"[A-Za-z0-9._~-]{43,128}")
_MAX_CODE_CHARS = 128


@dataclass(frozen=True)
class GooseLogin:
    handoff_challenge: str
    state: str


@dataclass(frozen=True)
class GooseExchange:
    code: str
    code_verifier: str

    def __repr__(self) -> str:
        return "GooseExchange(<redacted>)"


def is_private_use_callback(uri: str) -> bool:
    """RFC 8252 section 7.1: a reverse-DNS private-use scheme (it contains a
    dot, so it is never `http` or `https`), a single-slash path and nothing
    else: no authority, so no userinfo, and no query or fragment."""
    if not uri.isascii() or "?" in uri or "#" in uri:
        return False
    scheme, separator, path = uri.partition(":")
    if not separator or not _PRIVATE_USE_SCHEME_PATTERN.fullmatch(scheme):
        return False
    if not _CALLBACK_PATH_PATTERN.fullmatch(path):
        return False
    try:
        parts = urlsplit(uri)
    except ValueError:
        return False
    return parts.scheme == scheme and not parts.netloc and parts.path == path


def is_callback_state(value: str) -> bool:
    return bool(_STATE_PATTERN.fullmatch(value))


def is_pkce_verifier(value: object) -> bool:
    """RFC 7636 section 4.1: 43 to 128 unreserved characters."""
    return isinstance(value, str) and bool(_PKCE_VERIFIER_PATTERN.fullmatch(value))


def parse_goose_login(query: list[tuple[str, str]], callback_uri: str) -> GooseLogin | None:
    values = _single_values(query, ("returnTo", "state", "code_challenge", "code_challenge_method"))
    if values is None:
        return None
    return_to, state, challenge, method = values
    if method != SUPPORTED_CHALLENGE_METHOD or return_to != callback_uri:
        return None
    if not is_callback_state(state) or not is_sha256_challenge(challenge):
        return None
    return GooseLogin(handoff_challenge=challenge, state=state)


def _single_values(query: list[tuple[str, str]], names: tuple[str, ...]) -> tuple[str, ...] | None:
    found = {name: [value for key, value in query if key == name] for name in names}
    if any(len(values) != 1 for values in found.values()):
        return None
    return tuple(found[name][0] for name in names)


def parse_goose_exchange(raw: bytes) -> GooseExchange | None:
    try:
        body = strict_json_loads(raw)
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(body, dict) or set(body) != EXCHANGE_FIELDS:
        return None
    code, verifier = body["code"], body["code_verifier"]
    if not _is_login_code(code) or not is_pkce_verifier(verifier):
        return None
    return GooseExchange(code=code, code_verifier=verifier)


def _is_login_code(value: object) -> bool:
    return isinstance(value, str) and 0 < len(value) <= _MAX_CODE_CHARS and value.isascii()


def is_empty_object_body(raw: bytes) -> bool:
    """The app posts `{}` to its read-only account routes."""
    try:
        body = strict_json_loads(raw)
    except (UnicodeDecodeError, ValueError):
        return False
    return body == {}


def callback_params(state: str, params: dict[str, str]) -> dict[str, str]:
    """The app drops a callback carrying any parameter but `code`, `state` and
    `error`, so the adapter's `error_description` is left off; the refusal
    reason stays in the adapter's own log line."""
    kept = {name: value for name, value in params.items() if name in CALLBACK_PARAMS}
    return {**kept, "state": state}
