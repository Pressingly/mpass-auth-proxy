import asyncio
import base64
import json
import logging
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt as pyjwt
import pytest

import main as m
from nip_fa.adapter import CODE_TTL_SECONDS, NipFaAdapter, _code_key
from nip_fa.config import AdapterConfig, AdapterConfigError, GooseCompatConfig
from nip_fa.goose_routes import PLATFORM_BACKUP_ID
from nip_fa.goose_validation import is_private_use_callback
from nip_fa.identities import StoredIdentity
from nip_fa.revocation import subject_mark_key
from nip_fa.sessions import REVALIDATION_INTERVAL_SECONDS, session_key
from nip_fa.urls import relay_audience
from nip_fa.validation import b64url_sha256
from tests.test_main import (  # noqa: F401  (autouse fixtures apply by import)
    _cognito_access_claims,
    fake_token_endpoint,
    reset_jwks_cache,
    reset_launchpad_pool_state,
    stub_launchpad_lookup,
)
from tests.test_nip_fa_assertions import redis_store  # noqa: F401
from tests.test_nip_fa_config import _ENABLED, _run_main
from tests.test_nip_fa_identity_key import _expected_keypair, identity_store  # noqa: F401
from tests.test_nip_fa_login import (  # noqa: F401  (fixtures apply by import)
    _HANDOFF_SECRET,
    _MPASS_ID,
    _REFRESH_TOKEN,
    _RETURN_TO,
    _T0,
    _bridge_state,
    _callback,
    _exchange,
    _idp_refresh_response,
    _is_test_client_request_line,
    _login_code,
    client,
    clock,
)
from tests.test_nip_fa_nip98 import OTHER_SECRET, encode_proof, http_auth_tags, signed_event

_CONTRACT = json.loads((Path(__file__).parent / "fixtures" / "buzz_mobile_goose_contract.json").read_text())
_ROUTES = _CONTRACT["routes"]
_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
_CHALLENGE = b64url_sha256(_VERIFIER)
_STATE = "c3RhdGUtb2YtdGhlLWJyb3dzZXItYXR0ZW1wdC0wMDE"
_EMAIL = "jane.doe@corp.example"
_MOBILE_ENV = {"BUZZ_MOBILE_COMPAT_ENABLED": "true", "BUZZ_MOBILE_CALLBACK_URI": "com.example.buzz:/auth/callback"}


def _goose() -> GooseCompatConfig:
    return m._BUZZ_ADAPTER_CONFIG.goose


def _callback_uri() -> str:
    return _goose().callback_uri


def _path(route: str) -> str:
    return _ROUTES[route]["path"]


def _login_params(**overrides):
    params = {
        "type": "cli",
        "product": "buzz",
        "returnTo": _callback_uri(),
        "state": _STATE,
        "code_challenge": _CHALLENGE,
        "code_challenge_method": "S256",
    }
    params.update(overrides)
    return {key: value for key, value in params.items() if value is not None}


def _start(**overrides):
    return client.get(_path("login"), params=_login_params(**overrides), follow_redirects=False)


def _callback_query(response) -> dict:
    location = response.headers["location"]
    assert location.startswith(_callback_uri() + "?"), location
    return parse_qs(urlsplit(location).query)


def _goose_code(**callback_kwargs) -> str:
    response = _callback(_bridge_state(_start()), **callback_kwargs)
    assert response.status_code == 302, response.text
    return _callback_query(response)["code"][0]


def _goose_exchange(code, verifier=_VERIFIER, **extra):
    return client.post(_path("exchange"), json={"code": code, "code_verifier": verifier, **extra})


def _signed_in() -> str:
    response = _goose_exchange(_goose_code())
    assert response.status_code == 200, response.text
    return response.json()["session_credential"]


def _credential(credential) -> dict:
    return {"X-BB-Session-Credential": credential}


def _me(credential):
    return client.get(_path("me"), headers=_credential(credential))


def _post_empty(route, credential, body=b"{}", **headers):
    return client.post(
        _path(route), content=body, headers={"Content-Type": "application/json", **_credential(credential), **headers}
    )


def _relay() -> str:
    return sorted(m._BUZZ_ADAPTER_CONFIG.relay_urls)[0]


def _assertion_body(nostr_pubkey=None) -> bytes:
    return json.dumps({"relay_url": _relay(), "nostr_pubkey": nostr_pubkey or _expected_keypair().pubkey_hex}).encode()


def _proof(body: bytes, *, url=None, secret=None) -> str:
    secret = secret or bytes.fromhex(_expected_keypair().secret_key_hex)
    event = signed_event(secret, tags=http_auth_tags(body, url or _goose().assertions_url), created_at=_T0)
    return encode_proof(event)


def _assert(credential, body=None, proof=None, proof_header="Authorization"):
    body = body if body is not None else _assertion_body()
    headers = {"Content-Type": "application/json", **_credential(credential)}
    headers[proof_header] = proof if proof is not None else _proof(body)
    return client.post(_path("assertions"), content=body, headers=headers)


def _end_subject(redis_store):
    redis_store.values[subject_mark_key(_MPASS_ID)] = "1"


def _idp_unreachable_after_an_hour(monkeypatch, clock):
    monkeypatch.setattr(httpx.AsyncClient, "post", _idp_refresh_response(500, {}))
    clock.now += REVALIDATION_INTERVAL_SECONDS


class TestContractFixture:
    def test_is_pinned_to_a_buzz_mobile_commit(self):
        assert _CONTRACT["buzz_mobile_repo"] == "Pressingly/buzz-mobile"
        assert _CONTRACT["buzz_mobile_commit"].startswith("cd51c5366a")

    def test_every_contract_route_is_served(self):
        served = {(route.path, method) for route in m.app.routes for method in getattr(route, "methods", ())}
        for route in _ROUTES.values():
            assert (route["path"], route["method"]) in served

    def test_the_assertion_url_is_the_public_origin_plus_the_contract_path(self):
        origin = m._BUZZ_ADAPTER_CONFIG.assertions_url.removesuffix("/nip-fa/v1/identity/assertions")
        assert _goose().assertions_url == origin + _path("assertions")


class TestMobileCompatConfig:
    @pytest.mark.parametrize("flag", ["", " ", "false", "0", "no", "FALSE"])
    def test_off_and_blank_mean_no_goose_surface(self, flag):
        assert AdapterConfig.from_env({**_ENABLED, "BUZZ_MOBILE_COMPAT_ENABLED": flag}).goose is None

    def test_off_when_unset(self):
        assert AdapterConfig.from_env(_ENABLED).goose is None

    @pytest.mark.parametrize("flag", ["true", "TRUE", "1", "yes", " true "])
    def test_on_reads_the_callback_and_assertion_url(self, flag):
        config = AdapterConfig.from_env({**_ENABLED, **_MOBILE_ENV, "BUZZ_MOBILE_COMPAT_ENABLED": flag})
        assert config.goose == GooseCompatConfig(
            callback_uri="com.example.buzz:/auth/callback",
            assertions_url="https://auth.example.com/api/goose/v1/buzz/identity/assertions",
        )

    @pytest.mark.parametrize("flag", ["maybe", "on", "enabled", "tru"])
    def test_an_unrecognised_flag_refuses_to_start(self, flag):
        with pytest.raises(AdapterConfigError, match="BUZZ_MOBILE_COMPAT_ENABLED must be true or false"):
            AdapterConfig.from_env({**_ENABLED, **_MOBILE_ENV, "BUZZ_MOBILE_COMPAT_ENABLED": flag})

    @pytest.mark.parametrize("flag", ["true", "maybe", ""])
    def test_is_not_read_while_the_adapter_is_off(self, flag):
        config = AdapterConfig.from_env({"BUZZ_ADAPTER_ENABLED": "false", "BUZZ_MOBILE_COMPAT_ENABLED": flag})
        assert config.enabled is False
        assert config.goose is None

    @pytest.mark.parametrize("callback", [
        "",
        "   ",
        "http://127.0.0.1:53682/callback",
        "https://auth.example.com/callback",
        "buzz:/auth/callback",
        "com.example.buzz://auth/callback",
        "com.example.buzz://user@host/callback",
        "com.example.buzz:auth/callback",
        "com.example.buzz:/auth/callback#fragment",
        "com.example.buzz:/auth/callback?code=x",
        "com.example.buzz:/auth/callback?state=x",
        "com.example.buzz:/auth/callback?x=1",
        "Com.Example.Buzz:/auth/callback",
        "com.example.buzz:/auth/call back",
        "com.example.buzz:/auth/\ncallback",
        "com.example.buzz:/auth/\tcallback",
        "com.example.büzz:/auth/callback",
        ".example.buzz:/auth/callback",
        "com.example.buzz:",
    ])
    def test_a_callback_that_is_not_a_private_use_uri_refuses_to_start(self, callback):
        with pytest.raises(AdapterConfigError, match="BUZZ_MOBILE_CALLBACK_URI"):
            AdapterConfig.from_env({**_ENABLED, **_MOBILE_ENV, "BUZZ_MOBILE_CALLBACK_URI": callback})

    @pytest.mark.parametrize("callback", [
        "com.example.buzz:/auth/callback",
        "xyz.block.buzz.mobile:/auth/callback",
        "com.pressingly.buzz:/oauth/callback",
        "com.example.buzz-app:/cb",
    ])
    def test_private_use_callbacks(self, callback):
        assert is_private_use_callback(callback)


_GOOSE_PROBE = (
    "import json, main\n"
    "from fastapi.testclient import TestClient\n"
    "client = TestClient(main.app)\n"
    "routes = json.loads({routes!r})\n"
    "statuses = {{name: client.request(r['method'], r['path'], json={{}} if r['method'] == 'POST' else None).status_code\n"
    "            for name, r in routes.items()}}\n"
    "statuses['nip_fa_custom_scheme'] = client.get('/nip-fa/v1/login/start', params={{\n"
    "    'return_to': 'com.example.buzz:/auth/callback', 'handoff_challenge': {challenge!r},\n"
    "    'handoff_challenge_method': 'S256'}}, follow_redirects=False).status_code\n"
    "print(json.dumps(statuses))\n"
).format(routes=json.dumps(_ROUTES), challenge=_CHALLENGE)


class TestFlagOff:
    @pytest.mark.parametrize("flag", ["false", "", None])
    def test_every_goose_path_404s_and_nip_fa_still_refuses_a_custom_scheme(self, flag):
        overrides = {**_ENABLED, "BUZZ_MOBILE_CALLBACK_URI": "com.example.buzz:/auth/callback"}
        if flag is not None:
            overrides["BUZZ_MOBILE_COMPAT_ENABLED"] = flag

        result = _run_main(_GOOSE_PROBE, **overrides)

        assert result.returncode == 0, result.stderr
        statuses = json.loads(result.stdout.strip().splitlines()[-1])
        assert statuses.pop("nip_fa_custom_scheme") == 400
        assert statuses == {name: 404 for name in _ROUTES}

    def test_flag_on_with_the_adapter_off_starts_without_the_goose_surface(self):
        result = _run_main(_GOOSE_PROBE, **_MOBILE_ENV)

        assert result.returncode == 0, result.stderr
        statuses = json.loads(result.stdout.strip().splitlines()[-1])
        assert statuses == {**{name: 404 for name in _ROUTES}, "nip_fa_custom_scheme": 404}

    def test_an_adapter_without_the_goose_surface_does_not_own_a_goose_login(self):
        adapter = NipFaAdapter(replace(m._BUZZ_ADAPTER_CONFIG, goose=None), m._PlatformGateway())

        assert adapter.goose is None
        assert adapter.owns({"flow": "nip-fa"})
        assert not adapter.owns({"flow": "goose"})
        assert not any(route.path.startswith("/api/goose") for route in adapter.router.routes)

    def test_the_running_adapter_owns_both_flows(self):
        assert m._buzz_adapter.owns({"flow": "goose"}) and m._buzz_adapter.owns({"flow": "nip-fa"})


class TestNipFaUntouched:
    def test_nip_fa_still_refuses_the_mobile_callback_with_the_flag_on(self, redis_store):
        response = client.get("/nip-fa/v1/login/start", params={
            "return_to": _callback_uri(),
            "handoff_challenge": _CHALLENGE,
            "handoff_challenge_method": "S256",
        }, follow_redirects=False)

        assert response.status_code == 400
        assert response.json() == {"error": "invalid_request"}
        assert redis_store.keys_with_prefix("bridge_state:") == []

    def test_nip_fa_still_accepts_its_loopback_callback_with_the_flag_on(self, redis_store, clock):
        code = _login_code()
        response = _exchange(code)
        assert response.status_code == 200
        assert set(response.json()) == {"session_token", "expires_at", "email", "profile_projection"}

    def test_a_nip_fa_code_is_refused_by_the_goose_exchange(self, redis_store, clock):
        code = _login_code()

        assert _goose_exchange(code, verifier=_HANDOFF_SECRET).status_code == 400
        assert _exchange(code).status_code == 400

    def test_a_goose_code_is_refused_by_the_nip_fa_exchange(self, redis_store, clock):
        code = _goose_code()

        assert _exchange(code, secret=_VERIFIER).status_code == 400
        assert _goose_exchange(code).status_code == 400

    def test_a_nip_fa_session_token_is_the_same_credential_on_both_surfaces(self, redis_store, clock):
        token = _exchange(_login_code()).json()["session_token"]
        assert _me(token).json()["subject"] == _MPASS_ID


class TestLogin:
    def test_parks_the_flow_and_sends_the_browser_to_mpass(self, redis_store, clock):
        response = _start()

        assert response.status_code == 302
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["location"].startswith(m.MONETA_HOSTED_UI_URL)
        parked = json.loads(redis_store.values[f"bridge_state:{_bridge_state(response)}"])
        assert parked == {
            "flow": "goose",
            "return_to": _callback_uri(),
            "handoff_challenge": _CHALLENGE,
            "state": _STATE,
        }

    def test_extra_parameters_the_app_sends_are_ignored(self, redis_store, clock):
        assert _start(type="cli", product="buzz").status_code == 302
        assert _start(type=None, product=None).status_code == 302

    @pytest.mark.parametrize("overrides", [
        {"returnTo": "com.example.other:/auth/callback"},
        {"returnTo": _RETURN_TO},
        {"returnTo": "http://127.0.0.1:53682/auth/callback"},
        {"returnTo": "com.example.buzz:/auth/callback/"},
        {"returnTo": "com.example.buzz:/auth/callback#x"},
        {"returnTo": "com.example.buzz:/auth/callback?state=x"},
        {"returnTo": "COM.EXAMPLE.BUZZ:/auth/callback"},
        {"returnTo": None},
        {"code_challenge_method": "plain"},
        {"code_challenge_method": "s256"},
        {"code_challenge_method": None},
        {"code_challenge": None},
        {"code_challenge": _VERIFIER + "x"},
        {"code_challenge": "short"},
        {"state": None},
        {"state": ""},
        {"state": "short"},
        {"state": _STATE + "x"},
        {"state": _STATE[:-1] + "+"},
    ])
    def test_refuses_with_400_and_never_redirects(self, redis_store, overrides):
        response = _start(**overrides)

        assert response.status_code == 400
        assert response.json() == {"error": "invalid_request"}
        assert response.headers["cache-control"] == "no-store"
        assert redis_store.keys_with_prefix("bridge_state:") == []

    @pytest.mark.parametrize("name", ["returnTo", "state", "code_challenge", "code_challenge_method"])
    def test_a_repeated_parameter_is_refused(self, redis_store, name):
        query = list(_login_params().items()) + [(name, _login_params()[name])]
        response = client.get(_path("login"), params=query, follow_redirects=False)
        assert response.status_code == 400

    def test_plain_pkce_with_the_verifier_as_challenge_is_refused(self, redis_store):
        assert _start(code_challenge=_VERIFIER, code_challenge_method="plain").status_code == 400

    def test_callback_carries_only_code_and_state(self, redis_store, clock):
        response = _callback(_bridge_state(_start()))

        assert response.status_code == 302
        assert response.headers["cache-control"] == "no-store"
        query = _callback_query(response)
        assert sorted(query) == sorted(_ROUTES["login"]["callback_success_params"])
        assert query["state"] == [_STATE]
        assert len(redis_store.keys_with_prefix("nip_fa_code:")) == 1

    def test_corporate_id_mismatch_returns_error_and_state_without_a_code(self, redis_store, clock):
        response = _callback(
            _bridge_state(_start()),
            access_claims=_cognito_access_claims(**{"custom:corporate_id": "other-corp"}),
            corporate_id="corp-uuid-1234",
        )

        query = _callback_query(response)
        assert sorted(query) == sorted(_ROUTES["login"]["callback_error_params"])
        assert query == {"error": ["access_denied"], "state": [_STATE]}
        assert redis_store.keys_with_prefix("nip_fa_code:") == []

    def test_unverified_email_is_refused_with_error_and_state(self, redis_store, clock, caplog):
        with caplog.at_level(logging.INFO):
            response = _callback(_bridge_state(_start()), real_email=None)

        assert _callback_query(response) == {"error": ["access_denied"], "state": [_STATE]}
        assert redis_store.keys_with_prefix("nip_fa_code:") == []
        assert any("reason=email_verification_required" in r.getMessage() for r in caplog.records)

    def test_missing_refresh_token_fails_closed_with_server_error(self, redis_store, clock):
        response = _callback(_bridge_state(_start()), refresh_token=None)
        assert _callback_query(response) == {"error": ["server_error"], "state": [_STATE]}


class TestExchange:
    def test_opens_a_session_whose_expiry_matches_me(self, redis_store, clock):
        response = _goose_exchange(_goose_code())

        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        body = response.json()
        assert sorted(body) == sorted(_ROUTES["exchange"]["response_fields"])
        expires_at = datetime.fromisoformat(body["expires_at"])
        assert expires_at.timestamp() == _T0 + m._BUZZ_ADAPTER_CONFIG.session_ttl_seconds
        assert datetime.fromisoformat(_me(body["session_credential"]).json()["expires_at"]) == expires_at
        assert len(body["session_credential"]) <= 512

    def test_the_code_lives_two_minutes_at_most(self, redis_store, clock):
        code = _goose_code()
        assert redis_store.ttls[_code_key(code)] == CODE_TTL_SECONDS <= 120

    def test_a_reused_code_is_refused(self, redis_store, clock):
        code = _goose_code()
        assert _goose_exchange(code).status_code == 200
        second = _goose_exchange(code)
        assert second.status_code == 400
        assert second.json() == {"error": "invalid_request"}

    def test_an_expired_code_is_refused(self, redis_store, clock):
        code = _goose_code()
        del redis_store.values[_code_key(code)]
        assert _goose_exchange(code).status_code == 400

    def test_a_wrong_verifier_is_refused_and_burns_the_code(self, redis_store, clock):
        code = _goose_code()
        assert _goose_exchange(code, verifier="x" * 43).status_code == 400
        assert _goose_exchange(code).status_code == 400

    def test_the_challenge_itself_is_not_a_verifier(self, redis_store, clock):
        assert _goose_exchange(_goose_code(), verifier=_CHALLENGE).status_code == 400

    def test_an_exchange_for_a_revoked_subject_is_refused(self, redis_store, clock):
        code = _goose_code()
        _end_subject(redis_store)
        assert _goose_exchange(code).status_code == 400

    @pytest.mark.parametrize("body", [
        {"code": "c"},
        {"code_verifier": _VERIFIER},
        {"code": "c", "handoff_secret": _VERIFIER},
        {"code": "c", "code_verifier": _VERIFIER, "extra": 1},
        {"code": "c", "code_verifier": "short"},
        {"code": "c", "code_verifier": "v" * 129},
        {"code": "c", "code_verifier": _VERIFIER[:-1] + "+"},
        {"code": "", "code_verifier": _VERIFIER},
        {"code": 1, "code_verifier": _VERIFIER},
        {"code": "c" * 129, "code_verifier": _VERIFIER},
    ])
    def test_malformed_bodies_are_refused(self, redis_store, body):
        response = client.post(_path("exchange"), json=body)
        assert response.status_code == 400
        assert response.json() == {"error": "invalid_request"}

    @pytest.mark.parametrize("raw", [b"", b"[]", b"not json", b'{"code": "a", "code": "b", "code_verifier": "x"}'])
    def test_unparseable_bodies_are_refused(self, redis_store, raw):
        response = client.post(_path("exchange"), content=raw, headers={"Content-Type": "application/json"})
        assert response.status_code == 400

    def test_an_oversized_body_is_refused(self, redis_store):
        response = client.post(_path("exchange"), content=b"{" + b" " * 5000 + b"}")
        assert response.status_code == 413


class TestMe:
    def test_returns_the_mpass_id_as_subject(self, redis_store, clock):
        response = _me(_signed_in())

        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        body = response.json()
        assert set(_ROUTES["me"]["response_required_fields"]) <= set(body)
        assert set(body) <= set(_ROUTES["me"]["response_required_fields"] + _ROUTES["me"]["response_optional_fields"])
        assert body["subject"] == _MPASS_ID
        assert body["email"] == _EMAIL
        assert "account_status" not in body

    @pytest.mark.parametrize("headers, status, error", [
        ({}, 401, "session_required"),
        ({"X-BB-Session-Credential": ""}, 401, "session_required"),
        ({"X-BB-Session-Credential": "unknown-credential"}, 401, "session_required"),
    ])
    def test_refuses_without_a_session(self, redis_store, clock, headers, status, error):
        response = client.get(_path("me"), headers=headers)
        assert response.status_code == status
        assert response.json() == {"error": error}

    def test_a_bearer_token_is_not_a_session_credential_here(self, redis_store, clock):
        credential = _signed_in()
        response = client.get(_path("me"), headers={"Authorization": f"Bearer {credential}"})
        assert response.status_code == 401

    def test_a_repeated_credential_header_is_refused(self, redis_store, clock):
        credential = _signed_in()
        response = client.get(
            _path("me"), headers=[("X-BB-Session-Credential", credential), ("X-BB-Session-Credential", credential)]
        )
        assert response.status_code == 400

    def test_a_revoked_subject_ends_the_session(self, redis_store, clock):
        credential = _signed_in()
        _end_subject(redis_store)

        response = _me(credential)

        assert response.status_code == 401
        assert response.json() == {"error": "session_expired"}

    def test_a_corporate_id_mismatch_at_revalidation_ends_the_session(
        self, redis_store, clock, monkeypatch, fake_token_endpoint
    ):
        credential = _signed_in()
        monkeypatch.setattr(httpx.AsyncClient, "post", _idp_refresh_response())
        clock.now += REVALIDATION_INTERVAL_SECONDS
        monkeypatch.setattr(
            m, "_validate_corporate_id",
            _raises(m.CorporateIdMismatch("gone", reason="wrong_organization")),
        )

        response = _me(credential)

        assert response.status_code == 401
        assert response.json() == {"error": "session_expired"}
        assert session_key(credential) not in redis_store.values


def _logout(headers):
    return client.post(_path("logout"), headers=headers)


class TestLogout:
    def test_ends_the_session_so_the_credential_stops_working(self, redis_store, clock):
        credential = _signed_in()

        response = _logout(_credential(credential))

        assert response.status_code == 204
        assert response.content == b""
        assert response.headers["cache-control"] == "no-store"
        assert session_key(credential) not in redis_store.values
        assert _me(credential).json() == {"error": "session_required"}

    def test_the_credential_also_stops_working_on_nip_fa(self, redis_store, clock):
        credential = _signed_in()
        _logout(_credential(credential))

        response = client.get("/nip-fa/v1/session", headers={"Authorization": f"Bearer {credential}"})

        assert response.status_code == 401

    def test_only_that_session_ends(self, redis_store, clock):
        signed_out, other_device = _signed_in(), _signed_in()

        _logout(_credential(signed_out))

        assert _me(other_device).status_code == 200
        assert subject_mark_key(_MPASS_ID) not in redis_store.values

    def test_signing_out_twice_is_the_same_answer(self, redis_store, clock):
        credential = _signed_in()
        assert _logout(_credential(credential)).status_code == 204
        assert _logout(_credential(credential)).status_code == 204

    def test_an_unknown_credential_is_not_told_apart(self, redis_store, clock):
        assert _logout(_credential("unknown-credential")).status_code == 204

    def test_a_session_due_for_revalidation_ends_without_an_idp_call(self, redis_store, clock, monkeypatch):
        credential = _signed_in()
        monkeypatch.setattr(httpx.AsyncClient, "post", _raises(AssertionError("IdP called on logout")))
        clock.now += REVALIDATION_INTERVAL_SECONDS

        assert _logout(_credential(credential)).status_code == 204
        assert session_key(credential) not in redis_store.values

    def test_logs_the_mpass_id_never_the_credential(self, redis_store, clock, caplog):
        credential = _signed_in()
        caplog.set_level("INFO", logger="nip_fa.goose_routes")

        _logout(_credential(credential))

        assert f"mpass_id={_MPASS_ID}" in caplog.text
        assert credential not in caplog.text

    @pytest.mark.parametrize("headers", [{}, {"X-BB-Session-Credential": ""}])
    def test_refuses_without_a_credential(self, redis_store, clock, headers):
        response = _logout(headers)
        assert response.status_code == 401
        assert response.json() == {"error": "session_required"}

    def test_a_repeated_credential_header_is_refused_and_ends_nothing(self, redis_store, clock):
        credential = _signed_in()

        response = _logout([("X-BB-Session-Credential", credential), ("X-BB-Session-Credential", credential)])

        assert response.status_code == 400
        assert _me(credential).status_code == 200

    def test_a_bearer_token_is_not_a_session_credential_here(self, redis_store, clock):
        credential = _signed_in()

        response = _logout({"Authorization": f"Bearer {credential}"})

        assert response.status_code == 401
        assert _me(credential).status_code == 200

def _raises(error):
    async def raise_it(*args, **kwargs):
        raise error

    return raise_it


class TestCurrentIdentity:
    def test_returns_and_binds_the_platform_key(self, redis_store, clock, identity_store):
        response = _post_empty("current_identity", _signed_in())

        assert response.status_code == 200
        body = response.json()
        assert sorted(body) == _ROUTES["current_identity"]["response_fields"]
        assert body == {"identity": {"pubkey_hex": _expected_keypair().pubkey_hex}}
        assert "secret" not in response.text
        assert identity_store.calls == [(_MPASS_ID, _expected_keypair().pubkey_hex, _EMAIL)]

    def test_a_revoked_identity_is_refused(self, redis_store, clock, identity_store):
        credential = _signed_in()
        identity_store.rows[_MPASS_ID] = StoredIdentity(_expected_keypair().pubkey_hex, revoked=True)

        response = _post_empty("current_identity", credential)

        assert response.status_code == 403
        assert response.json() == {"error": "authorization_denied"}

    def test_a_key_bound_elsewhere_is_a_binding_mismatch(self, redis_store, clock, identity_store):
        credential = _signed_in()
        identity_store.rows[_MPASS_ID] = StoredIdentity("ab" * 32, revoked=False)

        assert _post_empty("current_identity", credential).json() == {"error": "binding_mismatch"}

    def test_unreachable_idp_at_revalidation_is_unavailable(
        self, redis_store, clock, identity_store, monkeypatch, fake_token_endpoint
    ):
        credential = _signed_in()
        _idp_unreachable_after_an_hour(monkeypatch, clock)

        response = _post_empty("current_identity", credential)

        assert response.status_code == 503
        assert response.json() == {"error": "issuance_unavailable"}

    @pytest.mark.parametrize("body", [b"", b"[]", b'{"x": 1}', b"null"])
    def test_a_body_other_than_an_empty_object_is_refused(self, redis_store, clock, identity_store, body):
        assert _post_empty("current_identity", _signed_in(), body=body).status_code == 400

    def test_without_a_session_is_session_required(self, redis_store, identity_store):
        response = client.post(_path("current_identity"), json={})
        assert response.status_code == 401


class TestAssertions:
    def test_issues_a_relay_assertion_for_the_bound_key(self, redis_store, clock, identity_store):
        response = _assert(_signed_in())

        assert response.status_code == 200, response.text
        assert response.headers["cache-control"] == "no-store"
        body = response.json()
        assert sorted(body) == sorted(_ROUTES["assertions"]["response_fields"])
        assert body["nostr_pubkey"] == _expected_keypair().pubkey_hex
        assert isinstance(body["expires_at"], int)
        claims = pyjwt.decode(body["assertion"], options={"verify_signature": False})
        assert claims["sub"] == _MPASS_ID
        assert claims["aud"] == relay_audience(_relay())
        assert claims["iss"] == m._BUZZ_ADAPTER_CONFIG.nip_fi_issuer

    def test_a_proof_signed_for_the_nip_fa_url_is_refused(self, redis_store, clock, identity_store):
        body = _assertion_body()
        response = _assert(_signed_in(), body, proof=_proof(body, url=m._BUZZ_ADAPTER_CONFIG.assertions_url))
        assert response.status_code == 403
        assert response.json() == {"error": "invalid_proof"}

    def test_the_proof_must_arrive_in_authorization(self, redis_store, clock, identity_store):
        response = _assert(_signed_in(), proof_header="Nostr-Authorization")
        assert response.status_code == 400
        assert response.json() == {"error": "invalid_request"}

    def test_a_proof_by_another_key_is_refused(self, redis_store, clock, identity_store):
        body = _assertion_body()
        response = _assert(_signed_in(), body, proof=_proof(body, secret=OTHER_SECRET))
        assert response.json() == {"error": "invalid_proof"}

    def test_a_malformed_proof_is_refused(self, redis_store, clock, identity_store):
        response = _assert(_signed_in(), proof="Nostr not-base64!")
        assert response.status_code == 403
        assert response.json() == {"error": "invalid_proof"}

    def test_a_revoked_identity_is_refused(self, redis_store, clock, identity_store):
        credential = _signed_in()
        identity_store.rows[_MPASS_ID] = StoredIdentity(_expected_keypair().pubkey_hex, revoked=True)
        assert _assert(credential).json() == {"error": "authorization_denied"}

    def test_an_unknown_relay_is_refused(self, redis_store, clock, identity_store):
        body = json.dumps({"relay_url": "wss://elsewhere.example.com", "nostr_pubkey": _expected_keypair().pubkey_hex})
        response = _assert(_signed_in(), body.encode())
        assert response.json() == {"error": "authorization_denied"}

    def test_without_a_session_is_session_required(self, redis_store, clock, identity_store):
        response = _assert("unknown-credential")
        assert response.status_code == 401
        assert response.json() == {"error": "session_required"}

    def test_a_revoked_subject_is_refused(self, redis_store, clock, identity_store):
        credential = _signed_in()
        _end_subject(redis_store)
        assert _assert(credential).json() == {"error": "session_expired"}

    def test_shares_the_session_rate_limit_with_nip_fa(self, redis_store, clock, identity_store):
        credential = _signed_in()
        rate_keys = redis_store.keys_with_prefix("nip_fa_assertion_rate:")
        assert rate_keys == []
        _assert(credential)
        assert redis_store.keys_with_prefix("nip_fa_assertion_rate:") == [
            "nip_fa_assertion_rate:" + session_key(credential)
        ]


class TestKeyRecovery:
    def test_returns_the_platform_key_as_the_one_recovered_backup(self, redis_store, clock, identity_store):
        response = _post_empty("key_recovery", _signed_in())

        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        body = response.json()
        assert sorted(body) == sorted(_ROUTES["key_recovery"]["response_fields"])
        assert body["failed_backup_ids"] == []
        (backup,) = body["backups"]
        assert sorted(backup) == sorted(_ROUTES["key_recovery"]["backup_fields"])
        expected = _expected_keypair()
        assert backup["backup_id"] == PLATFORM_BACKUP_ID
        assert backup["nostr_pubkey"] == expected.pubkey_hex
        assert len(backup["secret_key"]) == 43 and "=" not in backup["secret_key"]
        assert base64.urlsafe_b64decode(backup["secret_key"] + "=").hex() == expected.secret_key_hex

    def test_matches_the_nip_fa_identity_key_for_the_same_session(self, redis_store, clock, identity_store):
        token = _exchange(_login_code()).json()["session_token"]
        nip_fa_key = client.get("/nip-fa/v1/identity/key", headers={"Authorization": f"Bearer {token}"}).json()
        (backup,) = _post_empty("key_recovery", token).json()["backups"]
        assert base64.urlsafe_b64decode(backup["secret_key"] + "=").hex() == nip_fa_key["secret_key"]

    @pytest.mark.parametrize("headers", [{}, {"X-BB-Session-Credential": "unknown"}])
    def test_without_a_session_is_session_required(self, redis_store, identity_store, headers):
        response = client.post(_path("key_recovery"), json={}, headers=headers)
        assert response.status_code == 401
        assert "secret_key" not in response.text

    def test_a_revoked_identity_gets_no_key(self, redis_store, clock, identity_store):
        credential = _signed_in()
        identity_store.rows[_MPASS_ID] = StoredIdentity(_expected_keypair().pubkey_hex, revoked=True)

        response = _post_empty("key_recovery", credential)

        assert response.status_code == 403
        assert "secret_key" not in response.text

    def test_a_revoked_subject_gets_no_key(self, redis_store, clock, identity_store):
        credential = _signed_in()
        _end_subject(redis_store)
        assert _post_empty("key_recovery", credential).status_code == 401

    def test_unreachable_idp_at_revalidation_gets_no_key(
        self, redis_store, clock, identity_store, monkeypatch, fake_token_endpoint
    ):
        credential = _signed_in()
        _idp_unreachable_after_an_hour(monkeypatch, clock)

        response = _post_empty("key_recovery", credential)

        assert response.status_code == 503
        assert "secret_key" not in response.text

    def test_a_body_other_than_an_empty_object_is_refused(self, redis_store, clock, identity_store):
        assert _post_empty("key_recovery", _signed_in(), body=b'{"pubkey": "x"}').status_code == 400


class TestBackupStatus:
    def test_is_not_found_because_the_platform_holds_the_key(self, redis_store):
        response = client.post(_path("backup_status"), json={})
        assert response.status_code == _ROUTES["backup_status"]["status"]
        assert response.headers["cache-control"] == "no-store"


class TestLogging:
    def test_no_credential_or_key_material_is_logged(self, redis_store, clock, identity_store, caplog):
        with caplog.at_level(logging.DEBUG):
            code = _goose_code()
            credential = _goose_exchange(code).json()["session_credential"]
            _me(credential)
            _post_empty("current_identity", credential)
            backup = _post_empty("key_recovery", credential).json()["backups"][0]
            _assert(credential)

        logged = "\n".join(r.getMessage() for r in caplog.records if not _is_test_client_request_line(r))
        secrets_ = [code, credential, _VERIFIER, _STATE, _REFRESH_TOKEN, backup["secret_key"],
                    _expected_keypair().secret_key_hex, _EMAIL]
        for secret in secrets_:
            assert secret not in logged
        assert f"mpass_id={_MPASS_ID}" in logged


class TestAdapterRecordFlow:
    def test_a_code_record_without_a_flow_is_a_nip_fa_code(self, redis_store, clock):
        code = _login_code()
        adapter = m._buzz_adapter
        record = adapter.sealer.unseal(code, redis_store.values[_code_key(code)], b"nip-fa/login-code-record/v1")
        legacy = {key: value for key, value in record.items() if key != "flow"}
        redis_store.values[_code_key(code)] = adapter.sealer.seal(code, legacy, b"nip-fa/login-code-record/v1")

        assert _exchange(code).status_code == 200

    def test_the_session_service_is_shared(self, redis_store, clock):
        credential = _signed_in()
        lookup = asyncio.run(m._buzz_adapter.sessions.lookup(credential))
        assert lookup.session.identity.sub == _MPASS_ID
