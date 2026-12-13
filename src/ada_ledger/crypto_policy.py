from __future__ import annotations

import base64
import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import InitVar, dataclass
from dataclasses import field as dataclass_field
from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa

from .canonical_json import CanonicalizationError, canonicalize_json, parse_json_strict
from .interop import parse_spiffe_id

JWS_TYPE = "application/adae-crypto-policy+jws"
POLICY_SCHEMA_VERSION = "adae-crypto-policy/1"
MAX_CRYPTO_POLICY_EPOCH = (1 << 53) - 1
POLICY_PURPOSES = frozenset(
    {
        "tls_key_establishment",
        "delegation_signature",
        "revocation_signature",
        "evidence_signature",
    }
)
SIGNATURE_PURPOSES = frozenset(POLICY_PURPOSES - {"tls_key_establishment"})
HYBRID_TLS_GROUPS = frozenset(
    {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}
)
PQ_SIGNATURE_ALGORITHMS = frozenset({"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"})
LEGACY_SIGNATURE_ALGORITHMS = frozenset({"EdDSA", "ES256", "RS256"})
SIGNATURE_ALGORITHMS = PQ_SIGNATURE_ALGORITHMS | LEGACY_SIGNATURE_ALGORITHMS
_B64URL = re.compile(r"^[A-Za-z0-9_-]+$")
_KID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_SHA256_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_KEY_LENGTHS = {"ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592}
_VERIFIED_POLICY_SEAL = object()


class CryptoPolicyError(ValueError):
    """Base class for rejected cryptographic policies or observations."""


class CryptoPolicySignatureError(CryptoPolicyError):
    """A crypto-policy JWS is malformed or its ML-DSA signature is invalid."""


class CryptoPolicyValidationError(CryptoPolicyError):
    """A signed crypto-policy document violates the versioned policy schema."""


class CryptoPolicyDenied(CryptoPolicyError):
    """An observed cryptographic state violates the verified policy."""


@dataclass(frozen=True, slots=True)
class TrustedCryptoPolicyKey:
    """An externally provisioned, public-only ML-DSA policy verification key."""

    kid: str
    algorithm: str
    issuer: str
    public_key_bytes: bytes
    not_before: datetime | None = None
    not_after: datetime | None = None
    revoked: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.kid, str) or not _KID.fullmatch(self.kid):
            raise CryptoPolicyValidationError("policy key id is invalid")
        if not isinstance(self.algorithm, str) or self.algorithm not in PQ_SIGNATURE_ALGORITHMS:
            raise CryptoPolicyValidationError("policy signing key must use an ML-DSA algorithm")
        if not isinstance(self.issuer, str) or not self.issuer or len(self.issuer) > 512:
            raise CryptoPolicyValidationError("policy key issuer is invalid")
        if not isinstance(self.public_key_bytes, bytes):
            raise CryptoPolicyValidationError("policy trust key must contain public-key bytes")
        if len(self.public_key_bytes) != _KEY_LENGTHS[self.algorithm]:
            raise CryptoPolicyValidationError("policy ML-DSA public-key length is invalid")
        if not isinstance(self.revoked, bool):
            raise CryptoPolicyValidationError("policy key revocation state must be boolean")
        for value in (self.not_before, self.not_after):
            if value is not None and (
                not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None
            ):
                raise CryptoPolicyValidationError("policy key validity timestamps must be timezone-aware")
        if self.not_before is not None and self.not_after is not None and self.not_after <= self.not_before:
            raise CryptoPolicyValidationError("policy key validity window is empty")


@dataclass(frozen=True, slots=True)
class VerifiedCryptoPolicy:
    """Immutable result returned only after JWS, schema, scope and epoch checks."""

    policy_id: str
    issuer: str
    tenant_id: str
    target_spiffe_id: str
    epoch: int
    issued_at: datetime
    not_before: datetime
    expires_at: datetime
    parent_policy_digest: str | None
    policy_digest: str
    signing_kid: str
    signing_algorithm: str
    purposes: Mapping[str, Mapping[str, Any]]
    _verification_token: InitVar[object]
    _verified_seal: object = dataclass_field(init=False, repr=False, compare=False, default=None)

    def __post_init__(self, _verification_token: object) -> None:
        if _verification_token is not _VERIFIED_POLICY_SEAL:
            raise TypeError("VerifiedCryptoPolicy objects must be created by CryptoPolicyVerifier")
        # Keep the seal out of init fields: dataclasses.replace() must not copy
        # successful-verification state onto modified policy contents.
        object.__setattr__(self, "_verified_seal", _VERIFIED_POLICY_SEAL)


class CryptoPolicyVerifier:
    """Verify version-1 ADAE crypto policies signed with RFC 9964 ML-DSA JWS.

    The trust-key map and minimum epoch MUST be loaded from an independently
    authenticated control plane. This class intentionally does not persist the
    anti-rollback high-water mark; callers must provide it from durable trusted
    state on every verification.
    """

    def __init__(
        self,
        trusted_keys: Mapping[str, TrustedCryptoPolicyKey],
        *,
        max_policy_lifetime: timedelta = timedelta(days=30),
        allowed_clock_skew: timedelta = timedelta(seconds=60),
        max_token_bytes: int = 1_048_576,
    ) -> None:
        if not isinstance(trusted_keys, Mapping) or not trusted_keys:
            raise CryptoPolicyValidationError("at least one trusted ML-DSA policy key is required")
        if not isinstance(max_policy_lifetime, timedelta) or max_policy_lifetime <= timedelta(0):
            raise CryptoPolicyValidationError("maximum policy lifetime must be a positive timedelta")
        if not isinstance(allowed_clock_skew, timedelta) or allowed_clock_skew < timedelta(0):
            raise CryptoPolicyValidationError("clock skew allowance must be a non-negative timedelta")
        if isinstance(max_token_bytes, bool) or not isinstance(max_token_bytes, int) or not 1024 <= max_token_bytes <= 4_194_304:
            raise CryptoPolicyValidationError("crypto-policy token size limit is outside safe bounds")
        keys: dict[str, TrustedCryptoPolicyKey] = {}
        for kid, key in trusted_keys.items():
            if not isinstance(key, TrustedCryptoPolicyKey) or not isinstance(kid, str) or kid != key.kid:
                raise CryptoPolicyValidationError("trusted policy-key map entry is invalid or does not match kid")
            keys[kid] = key
        self._trusted_keys = MappingProxyType(keys)
        self._max_policy_lifetime = max_policy_lifetime
        self._allowed_clock_skew = allowed_clock_skew
        self._max_token_bytes = max_token_bytes

    def verify(
        self,
        compact_jws: str,
        *,
        expected_tenant_id: str,
        expected_target_spiffe_id: str,
        minimum_epoch: int,
        expected_parent_digest: str | None = None,
        now: datetime | None = None,
    ) -> VerifiedCryptoPolicy:
        """Verify a signed policy for an exact tenant and SPIFFE workload.

        For epoch greater than one, expected_parent_digest is mandatory. The
        caller must obtain it, together with minimum_epoch, from durable trusted
        state; values supplied by an agent are not suitable anti-rollback state.
        """
        current_time = now if now is not None else datetime.now(UTC)
        if not isinstance(current_time, datetime) or current_time.tzinfo is None or current_time.utcoffset() is None:
            raise CryptoPolicyValidationError("verification time must be timezone-aware")
        if not isinstance(minimum_epoch, int) or isinstance(minimum_epoch, bool) or minimum_epoch < 1:
            raise CryptoPolicyValidationError("minimum policy epoch must be a positive integer")
        if not isinstance(expected_tenant_id, str) or not expected_tenant_id:
            raise CryptoPolicyValidationError("expected tenant and exact SPIFFE target are required")
        try:
            normalized_target = parse_spiffe_id(expected_target_spiffe_id).value
        except (TypeError, ValueError) as exc:
            raise CryptoPolicyValidationError("expected target must be a valid exact SPIFFE ID") from exc
        if normalized_target != expected_target_spiffe_id:
            raise CryptoPolicyValidationError("expected target SPIFFE ID must be canonical")

        header, payload_bytes, signing_input, signature = self._decode_jws(compact_jws)
        algorithm = header["alg"]
        kid = header["kid"]
        trusted_key = self._trusted_keys.get(kid)
        if trusted_key is None:
            raise CryptoPolicySignatureError("policy signing key id is not trusted")
        if trusted_key.revoked:
            raise CryptoPolicySignatureError("policy signing key is revoked")
        if trusted_key.algorithm != algorithm:
            raise CryptoPolicySignatureError("JWS algorithm does not match the trusted key profile")
        if trusted_key.not_before is not None and current_time < trusted_key.not_before:
            raise CryptoPolicySignatureError("policy signing key is not yet valid")
        if trusted_key.not_after is not None and current_time >= trusted_key.not_after:
            raise CryptoPolicySignatureError("policy signing key is expired")

        try:
            public_key_type = {
                "ML-DSA-44": mldsa.MLDSA44PublicKey,
                "ML-DSA-65": mldsa.MLDSA65PublicKey,
                "ML-DSA-87": mldsa.MLDSA87PublicKey,
            }[algorithm]
            public_key = public_key_type.from_public_bytes(trusted_key.public_key_bytes)
            # RFC 9964 requires an empty ML-DSA context for these JOSE algorithms.
            public_key.verify(signature, signing_input, context=b"")
        except InvalidSignature as exc:
            raise CryptoPolicySignatureError("crypto-policy ML-DSA signature is invalid") from exc
        except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
            raise CryptoPolicySignatureError("crypto-policy ML-DSA key or signature is unsupported") from exc

        try:
            payload = parse_json_strict(payload_bytes)
            if not isinstance(payload, dict):
                raise CryptoPolicyValidationError("crypto-policy payload must be a JSON object")
            if canonicalize_json(payload) != payload_bytes:
                raise CryptoPolicyValidationError("crypto-policy payload must use RFC 8785 JCS serialization")
        except CanonicalizationError as exc:
            raise CryptoPolicyValidationError("crypto-policy payload is not strict canonical JSON") from exc

        parsed = self._validate_policy(
            payload,
            trusted_issuer=trusted_key.issuer,
            expected_tenant_id=expected_tenant_id,
            expected_target_spiffe_id=expected_target_spiffe_id,
            minimum_epoch=minimum_epoch,
            expected_parent_digest=expected_parent_digest,
            now=current_time,
        )
        frozen_purposes = _freeze(payload["purposes"])
        return VerifiedCryptoPolicy(
            policy_id=payload["policy_id"],
            issuer=payload["issuer"],
            tenant_id=payload["tenant_id"],
            target_spiffe_id=payload["target_spiffe_id"],
            epoch=payload["epoch"],
            issued_at=parsed["issued_at"],
            not_before=parsed["not_before"],
            expires_at=parsed["expires_at"],
            parent_policy_digest=payload["parent_policy_digest"],
            policy_digest="sha256:" + hashlib.sha256(payload_bytes).hexdigest(),
            signing_kid=kid,
            signing_algorithm=algorithm,
            purposes=frozen_purposes,
            _verification_token=_VERIFIED_POLICY_SEAL,
        )

    def _decode_jws(self, token: str) -> tuple[dict[str, Any], bytes, bytes, bytes]:
        if not isinstance(token, str) or not token or not token.isascii() or len(token) > self._max_token_bytes:
            raise CryptoPolicySignatureError("crypto-policy JWS is missing, non-ASCII or exceeds the size limit")
        segments = token.split(".")
        if len(segments) != 3:
            raise CryptoPolicySignatureError("crypto-policy must use compact JWS serialization")
        protected_segment, payload_segment, signature_segment = segments
        try:
            protected_bytes = _b64url_decode(protected_segment)
            payload_bytes = _b64url_decode(payload_segment)
            signature = _b64url_decode(signature_segment)
            header = parse_json_strict(protected_bytes)
            if not isinstance(header, dict) or canonicalize_json(header) != protected_bytes:
                raise CryptoPolicySignatureError("JWS protected header must be canonical JSON")
        except CryptoPolicySignatureError:
            raise
        except (ValueError, CanonicalizationError, UnicodeError) as exc:
            raise CryptoPolicySignatureError("crypto-policy JWS has invalid base64url or protected JSON") from exc
        if set(header) != {"alg", "kid", "typ"}:
            raise CryptoPolicySignatureError("JWS protected header has missing or unsupported members")
        if header.get("typ") != JWS_TYPE:
            raise CryptoPolicySignatureError("JWS typ does not identify an ADAE crypto-policy")
        algorithm = header.get("alg")
        if not isinstance(algorithm, str) or algorithm not in PQ_SIGNATURE_ALGORITHMS:
            raise CryptoPolicySignatureError("crypto-policy JWS must use an RFC 9964 ML-DSA algorithm")
        if not isinstance(header.get("kid"), str) or not _KID.fullmatch(header["kid"]):
            raise CryptoPolicySignatureError("crypto-policy JWS kid is invalid")
        signing_input = (protected_segment + "." + payload_segment).encode("ascii")
        return header, payload_bytes, signing_input, signature

    def _validate_policy(
        self,
        payload: dict[str, Any],
        *,
        trusted_issuer: str,
        expected_tenant_id: str,
        expected_target_spiffe_id: str,
        minimum_epoch: int,
        expected_parent_digest: str | None,
        now: datetime,
    ) -> dict[str, datetime]:
        required_fields = {
            "schema_version", "policy_id", "issuer", "tenant_id", "target_spiffe_id",
            "epoch", "issued_at", "not_before", "expires_at", "parent_policy_digest", "purposes",
        }
        if set(payload) != required_fields:
            raise CryptoPolicyValidationError("crypto-policy has missing or unsupported top-level fields")
        if payload["schema_version"] != POLICY_SCHEMA_VERSION:
            raise CryptoPolicyValidationError("unsupported crypto-policy schema version")
        for name, maximum in (("policy_id", 256), ("issuer", 512), ("tenant_id", 256), ("target_spiffe_id", 512)):
            value = payload[name]
            if not isinstance(value, str) or not value or len(value) > maximum:
                raise CryptoPolicyValidationError(f"crypto-policy {name} is invalid")
        if payload["issuer"] != trusted_issuer:
            raise CryptoPolicyValidationError("crypto-policy issuer does not match the trusted signing key")
        if payload["tenant_id"] != expected_tenant_id:
            raise CryptoPolicyValidationError("crypto-policy tenant scope does not match the protected action")
        if payload["target_spiffe_id"] != expected_target_spiffe_id:
            raise CryptoPolicyValidationError("crypto-policy SPIFFE target does not match the protected workload")
        if not payload["target_spiffe_id"].startswith("spiffe://"):
            raise CryptoPolicyValidationError("crypto-policy target must be an exact SPIFFE ID")
        epoch = payload["epoch"]
        if (
            not isinstance(epoch, int)
            or isinstance(epoch, bool)
            or not 1 <= epoch <= MAX_CRYPTO_POLICY_EPOCH
        ):
            raise CryptoPolicyValidationError("crypto-policy epoch must be a positive exactly representable integer")
        if epoch < minimum_epoch:
            raise CryptoPolicyValidationError("crypto-policy epoch is below the trusted high-water mark")

        parent = payload["parent_policy_digest"]
        if epoch == 1:
            if parent is not None or expected_parent_digest is not None:
                raise CryptoPolicyValidationError("genesis policy must not have a parent digest")
        else:
            if not isinstance(parent, str) or not _SHA256_DIGEST.fullmatch(parent):
                raise CryptoPolicyValidationError("non-genesis policy requires a valid SHA-256 parent digest")
            if not isinstance(expected_parent_digest, str) or not _SHA256_DIGEST.fullmatch(expected_parent_digest):
                raise CryptoPolicyValidationError("trusted parent digest is required for a non-genesis policy")
            if parent != expected_parent_digest:
                raise CryptoPolicyValidationError("crypto-policy parent digest does not match trusted state")

        times: dict[str, datetime] = {}
        for field in ("issued_at", "not_before", "expires_at"):
            times[field] = _parse_utc_timestamp(payload[field], field)
        if times["issued_at"] > now + self._allowed_clock_skew:
            raise CryptoPolicyValidationError("crypto-policy issued_at is too far in the future")
        if times["issued_at"] > times["not_before"]:
            raise CryptoPolicyValidationError("crypto-policy not_before precedes issued_at")
        if times["not_before"] > now:
            raise CryptoPolicyValidationError("crypto-policy is not yet valid")
        if times["expires_at"] <= now:
            raise CryptoPolicyValidationError("crypto-policy has expired")
        if times["expires_at"] <= times["not_before"]:
            raise CryptoPolicyValidationError("crypto-policy validity window is empty")
        if times["expires_at"] - times["not_before"] > self._max_policy_lifetime:
            raise CryptoPolicyValidationError("crypto-policy lifetime exceeds the configured maximum")

        self._validate_purposes(payload["purposes"], policy_expires_at=times["expires_at"], now=now)
        return times

    @staticmethod
    def _validate_purposes(
        purposes: Any, *, policy_expires_at: datetime, now: datetime
    ) -> None:
        if not isinstance(purposes, dict) or set(purposes) != POLICY_PURPOSES:
            raise CryptoPolicyValidationError("crypto-policy must define every required purpose exactly once")
        tls = purposes["tls_key_establishment"]
        if not isinstance(tls, dict) or set(tls) != {"allowed_groups", "allow_classical_fallback"}:
            raise CryptoPolicyValidationError("TLS key-establishment policy has unsupported fields")
        groups = _unique_string_list(tls["allowed_groups"], "TLS allowed_groups")
        if not groups or not set(groups) <= HYBRID_TLS_GROUPS:
            raise CryptoPolicyValidationError("TLS policy must allow at least one RFC 10024 hybrid group")
        if tls["allow_classical_fallback"] is not False:
            raise CryptoPolicyValidationError("classical-only TLS fallback is prohibited by this policy profile")

        for purpose in SIGNATURE_PURPOSES:
            signature_policy = purposes[purpose]
            if not isinstance(signature_policy, dict) or set(signature_policy) != {
                "required_algorithms", "allowed_algorithms", "legacy_allowed_until"
            }:
                raise CryptoPolicyValidationError(f"{purpose} policy has unsupported fields")
            required = _unique_string_list(signature_policy["required_algorithms"], f"{purpose} required_algorithms")
            allowed = _unique_string_list(signature_policy["allowed_algorithms"], f"{purpose} allowed_algorithms")
            if not required or not allowed or not set(required) <= set(allowed):
                raise CryptoPolicyValidationError(f"{purpose} algorithm requirements are inconsistent")
            if not set(required) <= PQ_SIGNATURE_ALGORITHMS:
                raise CryptoPolicyValidationError(f"{purpose} must require one or more PQ signature algorithms")
            if not set(allowed) <= SIGNATURE_ALGORITHMS:
                raise CryptoPolicyValidationError(f"{purpose} allows an unknown signature algorithm")
            legacy_allowed = set(allowed) & LEGACY_SIGNATURE_ALGORITHMS
            legacy_until = signature_policy["legacy_allowed_until"]
            if legacy_allowed:
                deadline = _parse_utc_timestamp(legacy_until, f"{purpose} legacy_allowed_until")
                if deadline > policy_expires_at:
                    raise CryptoPolicyValidationError(f"{purpose} legacy exception outlives the policy")
            elif legacy_until is not None:
                raise CryptoPolicyValidationError(f"{purpose} has a legacy deadline but allows no legacy algorithm")


def check_tls_negotiation(
    policy: VerifiedCryptoPolicy,
    *,
    tls_version: str | None,
    negotiated_group: str | None,
    now: datetime | None = None,
) -> None:
    """Reject a TLS observation outside policy; caller must authenticate measurement source.

    This helper checks measured values. It does not prove that the supplied
    values came from a trusted TLS stack or proxy; that attestation adapter is a
    separate integration requirement.
    """
    _require_verified_policy(policy)
    current_time = now if now is not None else datetime.now(UTC)
    if not isinstance(current_time, datetime) or current_time.tzinfo is None or current_time.utcoffset() is None:
        raise CryptoPolicyDenied("policy decision time must be timezone-aware")
    if current_time < policy.not_before or current_time >= policy.expires_at:
        raise CryptoPolicyDenied("crypto policy is not currently valid")
    tls_policy = policy.purposes["tls_key_establishment"]
    if tls_version != "TLSv1.3":
        raise CryptoPolicyDenied("TLS version is not TLS 1.3")
    if negotiated_group not in tls_policy["allowed_groups"]:
        raise CryptoPolicyDenied("actual negotiated TLS group is not an allowed PQ/T hybrid group")


def check_signature_algorithms(
    policy: VerifiedCryptoPolicy,
    *,
    purpose: str,
    observed_algorithms: Sequence[str],
    now: datetime | None = None,
) -> None:
    """Require every policy-mandated PQ signature and reject unapproved extras.

    The caller remains responsible for verifying each signature over the exact
    object using the named key. This function only evaluates the authenticated
    algorithm set supplied by that verifier; it is not a signature verifier.
    """
    _require_verified_policy(policy)
    if not isinstance(purpose, str) or purpose not in SIGNATURE_PURPOSES:
        raise CryptoPolicyDenied("unknown signature purpose")
    current_time = now if now is not None else datetime.now(UTC)
    if not isinstance(current_time, datetime) or current_time.tzinfo is None or current_time.utcoffset() is None:
        raise CryptoPolicyDenied("signature policy evaluation time must be timezone-aware")
    if current_time < policy.not_before or current_time >= policy.expires_at:
        raise CryptoPolicyDenied("crypto policy is not currently valid")
    if isinstance(observed_algorithms, (str, bytes)) or not isinstance(observed_algorithms, Sequence):
        raise CryptoPolicyDenied("observed signature algorithms must be a sequence")
    observed = tuple(observed_algorithms)
    if not observed or any(not isinstance(item, str) for item in observed) or len(set(observed)) != len(observed):
        raise CryptoPolicyDenied("observed signature algorithm set is empty, malformed or duplicated")
    requirement = policy.purposes[purpose]
    allowed = frozenset(requirement["allowed_algorithms"])
    required = frozenset(requirement["required_algorithms"])
    if not set(observed) <= allowed:
        raise CryptoPolicyDenied("observed signature set contains an algorithm not allowed by policy")
    if not required <= set(observed):
        raise CryptoPolicyDenied("one or more policy-required PQ signatures are missing")
    legacy_present = set(observed) & LEGACY_SIGNATURE_ALGORITHMS
    deadline_value = requirement["legacy_allowed_until"]
    if legacy_present:
        deadline = _parse_utc_timestamp(deadline_value, f"{purpose} legacy_allowed_until")
        if current_time >= deadline:
            raise CryptoPolicyDenied("legacy signature appeared after its approved transition deadline")


def _require_verified_policy(policy: VerifiedCryptoPolicy) -> None:
    if (
        type(policy) is not VerifiedCryptoPolicy
        or policy._verified_seal is not _VERIFIED_POLICY_SEAL
    ):
        raise CryptoPolicyDenied("a policy produced by successful cryptographic verification is required")


def _parse_utc_timestamp(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z", value
    ):
        raise CryptoPolicyValidationError(f"{field} must be an RFC 3339 UTC timestamp ending in Z")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise CryptoPolicyValidationError(f"{field} is not a valid RFC 3339 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise CryptoPolicyValidationError(f"{field} must use UTC")
    return parsed.astimezone(UTC)


def _unique_string_list(value: Any, field: str) -> tuple[str, ...]:
    if not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value):
        raise CryptoPolicyValidationError(f"{field} must be an array of non-empty strings")
    if len(value) != len(set(value)):
        raise CryptoPolicyValidationError(f"{field} contains duplicate values")
    return tuple(value)


def crypto_policy_signing_kid(compact_jws: str) -> str:
    """Extract the validated protected-header KID as an untrusted lookup hint.

    The caller MUST still pass the token through ``CryptoPolicyVerifier.verify``;
    this helper does not establish key trust or validate a signature.
    """
    if not isinstance(compact_jws, str) or not compact_jws.isascii() or len(compact_jws) > 1_048_576:
        raise CryptoPolicySignatureError("crypto-policy JWS is missing, non-ASCII or exceeds the size limit")
    segments = compact_jws.split(".")
    if len(segments) != 3:
        raise CryptoPolicySignatureError("crypto-policy must use compact JWS serialization")
    try:
        protected_bytes = _b64url_decode(segments[0])
        header = parse_json_strict(protected_bytes)
        if not isinstance(header, dict) or set(header) != {"alg", "kid", "typ"}:
            raise CryptoPolicySignatureError("JWS protected header has missing or unsupported members")
        if canonicalize_json(header) != protected_bytes:
            raise CryptoPolicySignatureError("JWS protected header must be canonical JSON")
        if header.get("typ") != JWS_TYPE:
            raise CryptoPolicySignatureError("JWS typ does not identify an ADAE crypto-policy")
        algorithm = header.get("alg")
        kid = header.get("kid")
        if not isinstance(algorithm, str) or algorithm not in PQ_SIGNATURE_ALGORITHMS:
            raise CryptoPolicySignatureError("crypto-policy JWS must use an RFC 9964 ML-DSA algorithm")
        if not isinstance(kid, str) or not _KID.fullmatch(kid):
            raise CryptoPolicySignatureError("crypto-policy JWS kid is invalid")
        return kid
    except CryptoPolicySignatureError:
        raise
    except (ValueError, CanonicalizationError, UnicodeError) as exc:
        raise CryptoPolicySignatureError("crypto-policy JWS has invalid base64url or protected JSON") from exc


def _b64url_decode(value: str) -> bytes:
    if not isinstance(value, str) or not value or not _B64URL.fullmatch(value):
        raise CryptoPolicySignatureError("JWS segment is not canonical base64url")
    padded = value + "=" * ((4 - len(value) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, UnicodeError) as exc:
        raise CryptoPolicySignatureError("JWS segment has invalid base64url encoding") from exc
    if _b64url_encode(raw) != value:
        raise CryptoPolicySignatureError("JWS segment uses a non-canonical base64url encoding")
    return raw


def _b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _freeze(value: Any) -> Any:
    if isinstance(value, dict):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    return value
