"""Buzz NIP-FA (Federated Identity Adapter) for mpass-auth-proxy.

Buzz desktop signs users in through this adapter, backed by the existing
mPass/Cognito login in main.py. It is mounted only when BUZZ_ADAPTER_ENABLED is
on.

Every public NIP-FA route lives under `/nip-fa/`, so the bundle needs one
`PathPrefix(`/nip-fa/`)` on the `mpass-bridge` Traefik router. A route outside
that prefix would fall through to the oauth2-proxy catch-all and answer the
desktop's non-redirecting HTTP client with a 302.

With BUZZ_MOBILE_COMPAT_ENABLED on, the Buzz mobile app's Builderlab-style API
is served under `/api/goose/` as thin routes over the same services
(goose_routes.py), and needs its own `PathPrefix(`/api/goose/`)` on that router.
"""

from .adapter import (
    EmailVerificationRequired,
    IdentityUnavailable,
    NipFaAdapter,
    PlatformGateway,
)
from .assertions import SigningKey
from .config import AdapterConfig, AdapterConfigError, GooseCompatConfig
from .identities import IdentityStoreUnavailable
from .routes import ROUTE_PREFIX
from .sessions import IdpUnavailable

__all__ = [
    "ROUTE_PREFIX",
    "AdapterConfig",
    "AdapterConfigError",
    "EmailVerificationRequired",
    "GooseCompatConfig",
    "IdentityStoreUnavailable",
    "IdentityUnavailable",
    "IdpUnavailable",
    "NipFaAdapter",
    "PlatformGateway",
    "SigningKey",
]
