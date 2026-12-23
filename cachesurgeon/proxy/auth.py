"""OIDC/JWT verification, mapped API key identities, and RBAC policy resolution."""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import json
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

_ADMIN_ROLES = frozenset(("admin", "security_admin"))
_FINOPS_ROLES = frozenset(("admin", "security_admin", "finops_admin"))

_RSA_HASHES: dict[str, Any] = {
    "RS256": hashes.SHA256,
    "RS384": hashes.SHA384,
    "RS512": hashes.SHA512,
}

_EC_SPECS: dict[str, tuple[type[ec.EllipticCurve], Any, int]] = {
    "ES256": (ec.SECP256R1, hashes.SHA256, 32),
    "ES384": (ec.SECP384R1, hashes.SHA384, 48),
    "ES512": (ec.SECP521R1, hashes.SHA512, 66),
}

_SUPPORTED_ALGS = frozenset((*_RSA_HASHES.keys(), *_EC_SPECS.keys(), "EdDSA", "HS256"))


class JWTVerificationError(Exception):
    """Raised when a JWT or required enterprise identity fails verification."""


@dataclass(frozen=True)
class VerifiedPrincipal:
    """Verified caller identity and merged RBAC/team budget policy overrides."""

    subject: str
    seat_id: str
    team: str
    role: str
    auth_method: str
    verified: bool = True
    policy_profile: str = ""
    max_session_usd: float | None = None
    max_seat_daily_usd: float | None = None
    max_team_daily_usd: float | None = None
    read_only_mode: bool | None = None
    allowed_models: tuple[str, ...] = ()
    claims: dict[str, Any] = field(default_factory=dict)
    authenticated_via_bearer: bool = False


def is_admin_role(principal: VerifiedPrincipal | None) -> bool:
    """Returns True if principal holds an admin or security_admin role."""
    return principal is not None and principal.role in _ADMIN_ROLES


def is_finops_role(principal: VerifiedPrincipal | None) -> bool:
    """Returns True if principal holds an admin, security_admin, or finops_admin role."""
    return principal is not None and principal.role in _FINOPS_ROLES


def _b64url_decode(segment: str) -> bytes:
    if not isinstance(segment, str) or not segment:
        raise JWTVerificationError("Invalid empty base64url segment")
    if any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for ch in segment):
        raise JWTVerificationError("Malformed base64url characters")
    rem = len(segment) % 4
    if rem == 1:
        raise JWTVerificationError("Invalid base64url length")
    padded = segment + ("=" * ((4 - rem) % 4))
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError) as exc:
        raise JWTVerificationError("Malformed base64url encoding") from exc


def _b64url_to_int(segment: str) -> int:
    raw = _b64url_decode(segment)
    if not raw:
        raise JWTVerificationError("Empty JWK integer component")
    return int.from_bytes(raw, "big")


def load_jwk_public_key(jwk: dict[str, Any]) -> Any:
    """Converts an RSA, EC (P-256/P-384/P-521), or OKP (Ed25519) JWK into a cryptography public key."""
    if not isinstance(jwk, Mapping):
        raise JWTVerificationError("JWK must be an object")
    kty = jwk.get("kty")
    if kty == "RSA":
        if "n" not in jwk or "e" not in jwk:
            raise JWTVerificationError("RSA JWK missing modulus 'n' or exponent 'e'")
        pub_nums = rsa.RSAPublicNumbers(e=_b64url_to_int(jwk["e"]), n=_b64url_to_int(jwk["n"]))
        return pub_nums.public_key()
    if kty == "EC":
        crv = jwk.get("crv")
        curve_map: dict[str, ec.EllipticCurve] = {
            "P-256": ec.SECP256R1(),
            "P-384": ec.SECP384R1(),
            "P-521": ec.SECP521R1(),
        }
        curve = curve_map.get(str(crv))
        if curve is None:
            raise JWTVerificationError(f"Unsupported EC curve: {crv}")
        if "x" not in jwk or "y" not in jwk:
            raise JWTVerificationError("EC JWK missing coordinate 'x' or 'y'")
        pub_nums = ec.EllipticCurvePublicNumbers(
            x=_b64url_to_int(jwk["x"]),
            y=_b64url_to_int(jwk["y"]),
            curve=curve,
        )
        return pub_nums.public_key()
    if kty == "OKP":
        crv = jwk.get("crv")
        if crv != "Ed25519":
            raise JWTVerificationError(f"Unsupported OKP curve: {crv}")
        if "x" not in jwk:
            raise JWTVerificationError("OKP JWK missing public key 'x'")
        raw_x = _b64url_decode(jwk["x"])
        try:
            return ed25519.Ed25519PublicKey.from_public_bytes(raw_x)
        except ValueError as exc:
            raise JWTVerificationError("Invalid Ed25519 public key bytes") from exc
    raise JWTVerificationError(f"Unsupported JWK key type: {kty}")


def _decode_jwt_header(token: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        raise JWTVerificationError("JWT must have exactly 3 dot-separated segments")
    header_bytes = _b64url_decode(parts[0])
    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise JWTVerificationError("Malformed JWT header JSON") from exc
    if not isinstance(header, dict):
        raise JWTVerificationError("JWT header must be a JSON object")
    return header


def _verify_asymmetric_with_jwk(
    alg: str,
    jwk: dict[str, Any],
    signing_input: bytes,
    sig_bytes: bytes,
) -> bool:
    jwk_use = jwk.get("use")
    if jwk_use is not None and jwk_use != "sig":
        return False
    jwk_alg = jwk.get("alg")
    if jwk_alg is not None and jwk_alg != alg:
        return False
    key = load_jwk_public_key(jwk)

    if alg in _RSA_HASHES:
        if not isinstance(key, rsa.RSAPublicKey):
            return False
        hash_cls = _RSA_HASHES[alg]
        try:
            key.verify(sig_bytes, signing_input, padding.PKCS1v15(), hash_cls())
            return True
        except InvalidSignature:
            return False

    if alg in _EC_SPECS:
        curve_cls, hash_cls, coord_size = _EC_SPECS[alg]
        if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, curve_cls):
            return False
        if len(sig_bytes) != 2 * coord_size:
            return False
        r = int.from_bytes(sig_bytes[:coord_size], "big")
        s = int.from_bytes(sig_bytes[coord_size:], "big")
        der_sig = encode_dss_signature(r, s)
        try:
            key.verify(der_sig, signing_input, ec.ECDSA(hash_cls()))
            return True
        except InvalidSignature:
            return False

    if alg == "EdDSA":
        if not isinstance(key, ed25519.Ed25519PublicKey):
            return False
        try:
            key.verify(sig_bytes, signing_input)
            return True
        except InvalidSignature:
            return False

    return False


def verify_jwt(
    token: str,
    *,
    jwks: Sequence[dict[str, Any]] = (),
    hs256_secret: str = "",
    issuer: str = "",
    audience: str = "",
    leeway_seconds: int = 30,
    now_ts: float | None = None,
    require_exp: bool = True,
) -> dict[str, Any]:
    """Verifies a compact JWS/JWT strictly rejecting alg:none, algorithm confusion, and bad claims."""
    if not isinstance(token, str) or not token.strip():
        raise JWTVerificationError("JWT token must be a non-empty string")
    token = token.strip()
    parts = token.split(".")
    if len(parts) != 3:
        raise JWTVerificationError("JWT must have exactly 3 dot-separated segments")
    header_b64, payload_b64, sig_b64 = parts

    header_bytes = _b64url_decode(header_b64)
    payload_bytes = _b64url_decode(payload_b64)
    sig_bytes = _b64url_decode(sig_b64)

    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise JWTVerificationError("Malformed JWT header JSON") from exc
    if not isinstance(header, dict):
        raise JWTVerificationError("JWT header must be a JSON object")

    try:
        claims = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise JWTVerificationError("Malformed JWT payload JSON") from exc
    if not isinstance(claims, dict):
        raise JWTVerificationError("JWT payload must be a JSON object")

    alg = header.get("alg")
    if not isinstance(alg, str) or alg.lower() == "none" or alg not in _SUPPORTED_ALGS:
        raise JWTVerificationError(f"Unsupported or forbidden JWT algorithm: {alg!r}")

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")

    if alg == "HS256":
        if not hs256_secret:
            raise JWTVerificationError("HS256 rejected: no explicit hs256_secret configured")
        expected_sig = hmac.new(hs256_secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(sig_bytes, expected_sig):
            raise JWTVerificationError("Invalid HS256 JWT signature")
    else:
        if not jwks:
            raise JWTVerificationError("No JWKS keys available for asymmetric JWT verification")
        kid = header.get("kid")
        if kid is not None:
            candidates = [k for k in jwks if isinstance(k, dict) and k.get("kid") == kid]
            if not candidates:
                raise JWTVerificationError(f"No matching JWK found for kid={kid!r}")
        else:
            candidates = [k for k in jwks if isinstance(k, dict)]

        verified = False
        for jwk in candidates:
            try:
                if _verify_asymmetric_with_jwk(alg, jwk, signing_input, sig_bytes):
                    verified = True
                    break
            except JWTVerificationError:
                continue
        if not verified:
            raise JWTVerificationError("Invalid JWT signature")

    now = float(time.time()) if now_ts is None else float(now_ts)
    leeway = max(0, int(leeway_seconds))

    if "exp" in claims:
        exp = claims["exp"]
        if isinstance(exp, bool) or not isinstance(exp, (int, float)):
            raise JWTVerificationError("Invalid 'exp' claim type")
        if now > float(exp) + leeway:
            raise JWTVerificationError("JWT token has expired")
    elif require_exp:
        raise JWTVerificationError("JWT missing required 'exp' claim.")

    if "nbf" in claims:
        nbf = claims["nbf"]
        if isinstance(nbf, bool) or not isinstance(nbf, (int, float)):
            raise JWTVerificationError("Invalid 'nbf' claim type")
        if now + leeway < float(nbf):
            raise JWTVerificationError("JWT token is not yet valid ('nbf')")

    if issuer:
        if claims.get("iss") != issuer:
            raise JWTVerificationError(f"JWT issuer mismatch: expected {issuer!r}")

    if audience:
        aud = claims.get("aud")
        if isinstance(aud, str):
            aud_ok = aud == audience
        elif isinstance(aud, list):
            aud_ok = any(isinstance(item, str) and item == audience for item in aud)
        else:
            aud_ok = False
        if not aud_ok:
            raise JWTVerificationError(f"JWT audience mismatch: expected {audience!r}")

    return claims


def _get_header(headers: Mapping[str, str], name: str) -> str:
    lower = name.lower()
    for k, v in headers.items():
        if k.lower() == lower:
            return str(v).strip()
    return ""


def _parse_jwks_json(raw: str | Sequence[dict[str, Any]] | Mapping[str, Any] | None) -> list[dict[str, Any]]:
    if not raw:
        return []
    if isinstance(raw, str):
        parsed = json.loads(raw)
    else:
        parsed = raw
    if isinstance(parsed, Mapping) and isinstance(parsed.get("keys"), list):
        return [k for k in parsed["keys"] if isinstance(k, dict)]
    if isinstance(parsed, list):
        return [k for k in parsed if isinstance(k, dict)]
    return []


def _extract_claim(
    claims: Mapping[str, Any],
    path: str,
    *,
    preferred_values: frozenset[str] = frozenset(),
) -> str:
    if not path:
        return ""
    if path in claims:
        val = claims[path]
    else:
        val: Any = claims
        for part in path.split("."):
            if isinstance(val, Mapping) and part in val:
                val = val[part]
            else:
                return ""
    if isinstance(val, str):
        return val.strip()
    if isinstance(val, (list, tuple)):
        str_items = [str(x).strip() for x in val if isinstance(x, str) and str(x).strip()]
        if not str_items:
            return ""
        if preferred_values:
            for item in str_items:
                if item in preferred_values:
                    return item
        return str_items[0]
    return ""


def _apply_policy_override(state: dict[str, Any], policy: Mapping[str, Any] | None) -> None:
    if not policy:
        return
    if "policy_profile" in policy and policy["policy_profile"] is not None:
        state["policy_profile"] = str(policy["policy_profile"]).strip()
    for num_field in ("max_session_usd", "max_seat_daily_usd", "max_team_daily_usd"):
        if num_field in policy and policy[num_field] is not None:
            state[num_field] = float(policy[num_field])
    if "read_only_mode" in policy and policy["read_only_mode"] is not None:
        state["read_only_mode"] = bool(policy["read_only_mode"])
    if "allowed_models" in policy and policy["allowed_models"] is not None:
        raw_models = policy["allowed_models"]
        if isinstance(raw_models, str):
            state["allowed_models"] = tuple(m.strip() for m in raw_models.split(",") if m.strip())
        elif isinstance(raw_models, (list, tuple)):
            state["allowed_models"] = tuple(str(m).strip() for m in raw_models if str(m).strip())


class IdentityResolver:
    """Resolves verified caller identities from OIDC JWTs or mapped proxy API keys."""

    def __init__(
        self,
        oidc_issuer: str = "",
        oidc_audience: str = "",
        oidc_jwks_url: str = "",
        oidc_jwks_json: str = "",
        oidc_hs256_secret: str = "",
        oidc_required: bool = False,
        oidc_seat_claim: str = "email",
        oidc_team_claim: str = "team",
        oidc_role_claim: str = "role",
        proxy_api_key_identities: Mapping[str, Mapping[str, Any]] | None = None,
        team_policies: Mapping[str, Mapping[str, Any]] | None = None,
        role_policies: Mapping[str, Mapping[str, Any]] | None = None,
        jwks_ttl_seconds: float = 300.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._oidc_issuer = (oidc_issuer or "").strip()
        self._oidc_audience = (oidc_audience or "").strip()
        self._oidc_jwks_url = (oidc_jwks_url or "").strip()
        self._static_jwks = _parse_jwks_json(oidc_jwks_json)
        self._oidc_hs256_secret = oidc_hs256_secret or ""
        self._oidc_required = bool(oidc_required)
        self._oidc_seat_claim = (oidc_seat_claim or "email").strip()
        self._oidc_team_claim = (oidc_team_claim or "team").strip()
        self._oidc_role_claim = (oidc_role_claim or "role").strip()
        self._proxy_api_key_identities: dict[str, dict[str, Any]] = {
            str(k): dict(v) for k, v in (proxy_api_key_identities or {}).items() if k and isinstance(v, Mapping)
        }
        self._team_policies: dict[str, dict[str, Any]] = {
            str(k): dict(v) for k, v in (team_policies or {}).items() if k and isinstance(v, Mapping)
        }
        self._role_policies: dict[str, dict[str, Any]] = {
            str(k): dict(v) for k, v in (role_policies or {}).items() if k and isinstance(v, Mapping)
        }
        self._jwks_ttl_seconds = max(0.0, float(jwks_ttl_seconds))
        self._client = client

        self._cached_jwks: list[dict[str, Any]] = []
        self._jwks_fetched_at: float = 0.0
        self._jwks_lock = asyncio.Lock()

    @property
    def oidc_configured(self) -> bool:
        return bool(self._oidc_jwks_url or self._static_jwks or self._oidc_hs256_secret)

    @property
    def enabled(self) -> bool:
        return bool(self.oidc_configured or self._oidc_required or self._proxy_api_key_identities)

    async def _fetch_remote_jwks(self) -> list[dict[str, Any]]:
        if not self._oidc_jwks_url:
            return []
        owns_client = self._client is None
        client = self._client or httpx.AsyncClient(timeout=5.0)
        try:
            resp = await client.get(self._oidc_jwks_url)
            if not (200 <= resp.status_code < 300):
                raise JWTVerificationError(f"JWKS fetch failed with HTTP {resp.status_code}")
            keys = _parse_jwks_json(resp.json())
            if not keys:
                raise JWTVerificationError("JWKS endpoint returned no keys")
            return keys
        except JWTVerificationError:
            raise
        except Exception as exc:
            raise JWTVerificationError(f"Failed to fetch JWKS: {exc}") from exc
        finally:
            if owns_client:
                await client.aclose()

    async def _get_jwks(self, *, force_refresh: bool = False) -> list[dict[str, Any]]:
        if not self._oidc_jwks_url:
            return list(self._static_jwks)
        now = time.monotonic()
        if not force_refresh and self._cached_jwks and (now - self._jwks_fetched_at) < self._jwks_ttl_seconds:
            return list(self._static_jwks) + list(self._cached_jwks)
        async with self._jwks_lock:
            now = time.monotonic()
            if not force_refresh and self._cached_jwks and (now - self._jwks_fetched_at) < self._jwks_ttl_seconds:
                return list(self._static_jwks) + list(self._cached_jwks)
            try:
                fetched = await self._fetch_remote_jwks()
            except JWTVerificationError:
                if self._cached_jwks or self._static_jwks:
                    return list(self._static_jwks) + list(self._cached_jwks)
                raise
            self._cached_jwks = fetched
            self._jwks_fetched_at = time.monotonic()
            return list(self._static_jwks) + list(self._cached_jwks)

    def _build_principal(
        self,
        *,
        subject: str,
        seat_id: str,
        team: str,
        role: str,
        auth_method: str,
        per_key_overrides: Mapping[str, Any] | None = None,
        claims: dict[str, Any] | None = None,
        authenticated_via_bearer: bool = False,
    ) -> VerifiedPrincipal:
        merged: dict[str, Any] = {
            "policy_profile": "",
            "max_session_usd": None,
            "max_seat_daily_usd": None,
            "max_team_daily_usd": None,
            "read_only_mode": None,
            "allowed_models": (),
        }
        _apply_policy_override(merged, self._role_policies.get(role))
        _apply_policy_override(merged, self._team_policies.get(team))
        _apply_policy_override(merged, per_key_overrides)
        return VerifiedPrincipal(
            subject=subject,
            seat_id=seat_id,
            team=team,
            role=role,
            auth_method=auth_method,
            verified=True,
            policy_profile=merged["policy_profile"],
            max_session_usd=merged["max_session_usd"],
            max_seat_daily_usd=merged["max_seat_daily_usd"],
            max_team_daily_usd=merged["max_team_daily_usd"],
            read_only_mode=merged["read_only_mode"],
            allowed_models=merged["allowed_models"],
            claims=dict(claims) if claims else {},
            authenticated_via_bearer=authenticated_via_bearer,
        )

    async def _verify_oidc_token(self, token: str) -> dict[str, Any]:
        header = _decode_jwt_header(token)
        alg = header.get("alg")
        if not isinstance(alg, str) or alg.lower() == "none" or alg not in _SUPPORTED_ALGS:
            raise JWTVerificationError(f"Unsupported or forbidden JWT algorithm: {alg!r}")
        if alg == "HS256":
            return verify_jwt(
                token,
                hs256_secret=self._oidc_hs256_secret,
                issuer=self._oidc_issuer,
                audience=self._oidc_audience,
            )

        jwks = await self._get_jwks(force_refresh=False)
        kid = header.get("kid")
        try:
            return verify_jwt(
                token,
                jwks=jwks,
                hs256_secret=self._oidc_hs256_secret,
                issuer=self._oidc_issuer,
                audience=self._oidc_audience,
            )
        except JWTVerificationError:
            if not self._oidc_jwks_url or kid is None:
                raise
            known_kids = {k.get("kid") for k in jwks if isinstance(k, dict)}
            if kid in known_kids:
                raise
            refreshed = await self._get_jwks(force_refresh=True)
            return verify_jwt(
                token,
                jwks=refreshed,
                hs256_secret=self._oidc_hs256_secret,
                issuer=self._oidc_issuer,
                audience=self._oidc_audience,
            )

    def _match_mapped_api_key(self, candidates: Sequence[str]) -> tuple[str, dict[str, Any]] | None:
        if not self._proxy_api_key_identities:
            return None
        matched_entry: tuple[str, dict[str, Any]] | None = None
        for cand in candidates:
            if not cand:
                continue
            for configured_key, meta in self._proxy_api_key_identities.items():
                if (
                    hmac.compare_digest(cand.encode("utf-8"), configured_key.encode("utf-8"))
                    and matched_entry is None
                ):
                    matched_entry = (configured_key, meta)
        return matched_entry

    async def resolve(
        self,
        headers: Mapping[str, str],
        *,
        proxy_api_keys: Sequence[str] = (),
    ) -> VerifiedPrincipal | None:
        """Resolves a verified principal from request headers.

        Precedence:
        1. ``X-CacheSurgeon-JWT`` header (always verified if present).
        2. ``Authorization: Bearer <3-segment-jwt>`` when OIDC is configured.
        3. Mapped ``proxy_api_key_identities`` via ``X-CacheSurgeon-Key`` or ``Authorization: Bearer <key>``.
        """
        _ = proxy_api_keys
        explicit_jwt = _get_header(headers, "x-cachesurgeon-jwt")
        auth_header = _get_header(headers, "authorization")
        bearer_token = ""
        if auth_header.lower().startswith("bearer "):
            bearer_token = auth_header[7:].strip()
        bearer_is_jwt = bool(bearer_token and bearer_token.count(".") == 2)

        jwt_token = ""
        if explicit_jwt:
            jwt_token = explicit_jwt
        elif bearer_is_jwt and (self.oidc_configured or self._oidc_required):
            jwt_token = bearer_token

        if jwt_token:
            claims = await self._verify_oidc_token(jwt_token)
            subject = str(claims.get("sub") or "").strip()
            seat_id = _extract_claim(claims, self._oidc_seat_claim) or subject or "default"
            team = _extract_claim(claims, self._oidc_team_claim) or "default"
            preferred_roles = _FINOPS_ROLES | frozenset(self._role_policies.keys())
            role = _extract_claim(claims, self._oidc_role_claim, preferred_values=preferred_roles) or "developer"
            via_bearer = not bool(explicit_jwt)
            return self._build_principal(
                subject=subject or seat_id,
                seat_id=seat_id,
                team=team,
                role=role,
                auth_method="oidc_jwt",
                claims=claims,
                authenticated_via_bearer=via_bearer,
            )

        cs_key = _get_header(headers, "x-cachesurgeon-key")
        matched = self._match_mapped_api_key([cs_key, bearer_token])
        if matched is not None:
            matched_key, meta = matched
            seat_id = str(meta.get("seat_id") or meta.get("subject") or "default").strip()
            subject = str(meta.get("subject") or seat_id).strip()
            team = str(meta.get("team") or "default").strip()
            role = str(meta.get("role") or "developer").strip()
            via_bearer = bool(
                bearer_token
                and hmac.compare_digest(bearer_token.encode("utf-8"), matched_key.encode("utf-8"))
            )
            return self._build_principal(
                subject=subject,
                seat_id=seat_id,
                team=team,
                role=role,
                auth_method="mapped_api_key",
                per_key_overrides=meta,
                authenticated_via_bearer=via_bearer,
            )

        if self._oidc_required:
            raise JWTVerificationError("Valid OIDC JWT or mapped API key identity required")
        return None
