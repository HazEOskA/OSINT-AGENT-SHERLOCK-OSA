from __future__ import annotations

import importlib.metadata
import os
from dataclasses import dataclass, field
from enum import StrEnum

from sherlock_osa.research import IdentifierKind


class SourceCost(StrEnum):
    FREE = "FREE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class SourceTrust(StrEnum):
    DIRECT = "DIRECT"
    AUTHORITATIVE = "AUTHORITATIVE"
    AGGREGATOR = "AGGREGATOR"
    ARCHIVE = "ARCHIVE"


@dataclass(frozen=True, slots=True)
class SourceDescriptor:
    name: str
    family: str
    supported_kinds: frozenset[IdentifierKind]
    required_capability: str
    max_identifier_depth: int
    priority: int = 50
    cost: SourceCost = SourceCost.FREE
    trust_class: SourceTrust = SourceTrust.DIRECT
    requires_key: bool = False
    credential_env: str | None = None
    optional_credential_env: str | None = None
    rate_limit: str = "PROVIDER_DEFINED"
    timeout_seconds: float = 30.0
    pivot_types: frozenset[IdentifierKind] = field(default_factory=frozenset)
    historical: bool = False
    identity_capable: bool = False
    package: str | None = None
    expected_version: str | None = None
    network_effect: bool = True
    # Sherlock/Karczma tool contract v0 promotion evidence. EXECUTABLE is
    # invalid without the full proof set (wrapper_ref, fixture_test_ref,
    # approved_by, version_pin, timeout_seconds); see
    # docs/TOOL_CONTRACT_PROMOTIONS.md. Default: not promoted.
    contract_status: str = "WRAPPED"
    risk_class: str = "PERSONAL_DATA"
    approved_by: str | None = None
    fixture_test_ref: str | None = None
    wrapper_ref: str | None = None
    version_pin: str | None = None

    @property
    def contract_executable(self) -> bool:
        return (
            self.contract_status == "EXECUTABLE"
            and self.risk_class == "PUBLIC_SOURCE"
            and bool(self.approved_by)
            and bool(self.fixture_test_ref)
            and bool(self.wrapper_ref)
            and bool(self.version_pin)
            and self.timeout_seconds > 0
        )

    @property
    def credential_configured(self) -> bool:
        if not self.requires_key:
            return True
        if not self.credential_env:
            return False
        return bool(os.getenv(self.credential_env, "").strip())

    @property
    def optional_credential_configured(self) -> bool:
        if not self.optional_credential_env:
            return False
        return bool(os.getenv(self.optional_credential_env, "").strip())

    def dependency_health(self) -> tuple[bool, str | None, bool]:
        if self.package is None:
            return True, "builtin", True
        try:
            version = importlib.metadata.version(self.package)
        except importlib.metadata.PackageNotFoundError:
            return False, None, False
        return True, version, version == self.expected_version

    def health(self) -> dict[str, object]:
        available, version, version_match = self.dependency_health()
        configuration_ready = available and version_match and self.credential_configured
        return {
            "name": self.name,
            "family": self.family,
            "supported_kinds": sorted(kind.value for kind in self.supported_kinds),
            "required_capability": self.required_capability,
            "package": self.package,
            "available": available,
            "version": version,
            "expected_version": self.expected_version,
            "version_match": version_match,
            "network_effect": self.network_effect,
            "max_identifier_depth": self.max_identifier_depth,
            "priority": self.priority,
            "cost": self.cost.value,
            "trust_class": self.trust_class.value,
            "requires_key": self.requires_key,
            "credential_env": self.credential_env,
            "credential_configured": self.credential_configured,
            "optional_credential_env": self.optional_credential_env,
            "optional_credential_configured": self.optional_credential_configured,
            "rate_limit": self.rate_limit,
            "timeout_seconds": self.timeout_seconds,
            "pivot_types": sorted(kind.value for kind in self.pivot_types),
            "historical": self.historical,
            "identity_capable": self.identity_capable,
            # Compatibility field: READY means configured, not truth-proven.
            "ready": configuration_ready,
            "configuration_ready": configuration_ready,
            "truth_state": "RUNTIME_CANARY_REQUIRED" if self.network_effect else "LOCAL_DETERMINISTIC",
            "contract_status": self.contract_status,
            "risk_class": self.risk_class,
            "approved_by": self.approved_by,
            "fixture_test_ref": self.fixture_test_ref,
            "wrapper_ref": self.wrapper_ref,
            "version_pin": self.version_pin,
            "contract_executable": self.contract_executable,
            "ready": available and version_match and self.credential_configured,
        }


HOLEHE = SourceDescriptor(
    name="holehe.email",
    family="IDENTITY",
    package="holehe",
    expected_version="1.61",
    supported_kinds=frozenset({IdentifierKind.EMAIL}),
    required_capability="osint.email.lookup",
    max_identifier_depth=2,
    priority=22,
    cost=SourceCost.MEDIUM,
    trust_class=SourceTrust.AGGREGATOR,
    timeout_seconds=55.0,
    pivot_types=frozenset({IdentifierKind.DOMAIN}),
    identity_capable=True,
)

MAIGRET = SourceDescriptor(
    name="maigret.username",
    family="IDENTITY",
    package="maigret",
    expected_version="0.6.5",
    supported_kinds=frozenset({IdentifierKind.USERNAME}),
    required_capability="osint.username.lookup",
    max_identifier_depth=2,
    priority=28,
    cost=SourceCost.HIGH,
    trust_class=SourceTrust.AGGREGATOR,
    timeout_seconds=55.0,
    pivot_types=frozenset({IdentifierKind.URL, IdentifierKind.EMAIL, IdentifierKind.USERNAME}),
    identity_capable=True,
)

SOCIAL_MESH_USERNAME = SourceDescriptor(
    name="socialmesh.username",
    family="SOCIAL_MESH",
    supported_kinds=frozenset({IdentifierKind.USERNAME}),
    required_capability="osint.username.lookup",
    max_identifier_depth=1,
    priority=18,
    cost=SourceCost.HIGH,
    trust_class=SourceTrust.AGGREGATOR,
    rate_limit="SITE_DEFINED",
    timeout_seconds=55.0,
    pivot_types=frozenset({IdentifierKind.URL}),
    identity_capable=True,
)

GRAVATAR_EMAIL = SourceDescriptor(
    name="gravatar.email",
    family="IDENTITY",
    supported_kinds=frozenset({IdentifierKind.EMAIL}),
    required_capability="osint.email.lookup",
    max_identifier_depth=3,
    priority=8,
    cost=SourceCost.FREE,
    trust_class=SourceTrust.DIRECT,
    optional_credential_env="GRAVATAR_API_KEY",
    rate_limit="PUBLIC_LIMITED_OR_KEYED",
    timeout_seconds=15.0,
    pivot_types=frozenset({IdentifierKind.URL, IdentifierKind.USERNAME}),
    identity_capable=True,
)

GITHUB_USERNAME = SourceDescriptor(
    name="github.username",
    family="CODE_IDENTITY",
    supported_kinds=frozenset({IdentifierKind.USERNAME}),
    required_capability="osint.username.lookup",
    max_identifier_depth=3,
    priority=8,
    cost=SourceCost.FREE,
    trust_class=SourceTrust.DIRECT,
    optional_credential_env="GITHUB_TOKEN",
    rate_limit="60_PER_HOUR_UNAUTHENTICATED",
    timeout_seconds=15.0,
    pivot_types=frozenset({IdentifierKind.URL, IdentifierKind.EMAIL, IdentifierKind.USERNAME}),
    identity_capable=True,
)

GITLAB_USERNAME = SourceDescriptor(
    name="gitlab.username",
    family="CODE_IDENTITY",
    supported_kinds=frozenset({IdentifierKind.USERNAME}),
    required_capability="osint.username.lookup",
    max_identifier_depth=3,
    priority=10,
    cost=SourceCost.FREE,
    trust_class=SourceTrust.DIRECT,
    optional_credential_env="GITLAB_TOKEN",
    rate_limit="PROVIDER_DEFINED",
    timeout_seconds=15.0,
    pivot_types=frozenset({IdentifierKind.URL, IdentifierKind.EMAIL, IdentifierKind.USERNAME}),
    identity_capable=True,
)

REDDIT_USERNAME = SourceDescriptor(
    name="reddit.username",
    family="SOCIAL_IDENTITY",
    supported_kinds=frozenset({IdentifierKind.USERNAME}),
    required_capability="osint.username.lookup",
    max_identifier_depth=3,
    priority=11,
    cost=SourceCost.FREE,
    trust_class=SourceTrust.DIRECT,
    rate_limit="PUBLIC_LIMITED",
    timeout_seconds=15.0,
    pivot_types=frozenset({IdentifierKind.URL}),
    identity_capable=True,
)

DOCKERHUB_USERNAME = SourceDescriptor(
    name="dockerhub.username",
    family="CODE_IDENTITY",
    supported_kinds=frozenset({IdentifierKind.USERNAME}),
    required_capability="osint.username.lookup",
    max_identifier_depth=3,
    priority=12,
    cost=SourceCost.FREE,
    trust_class=SourceTrust.DIRECT,
    rate_limit="PUBLIC_LIMITED",
    timeout_seconds=15.0,
    pivot_types=frozenset({IdentifierKind.URL}),
    identity_capable=True,
)

KEYBASE_USERNAME = SourceDescriptor(
    name="keybase.username",
    family="IDENTITY",
    supported_kinds=frozenset({IdentifierKind.USERNAME}),
    required_capability="osint.username.lookup",
    max_identifier_depth=2,
    priority=12,
    cost=SourceCost.FREE,
    trust_class=SourceTrust.DIRECT,
    rate_limit="PUBLIC_LIMITED",
    timeout_seconds=15.0,
    pivot_types=frozenset({IdentifierKind.URL, IdentifierKind.USERNAME}),
    identity_capable=True,
)

HACKERNEWS_USERNAME = SourceDescriptor(
    name="hackernews.username",
    family="COMMUNITY_IDENTITY",
    supported_kinds=frozenset({IdentifierKind.USERNAME}),
    required_capability="osint.username.lookup",
    max_identifier_depth=2,
    priority=14,
    cost=SourceCost.FREE,
    trust_class=SourceTrust.DIRECT,
    rate_limit="PUBLIC_LIMITED",
    timeout_seconds=15.0,
    pivot_types=frozenset({IdentifierKind.URL}),
    identity_capable=True,
)

DNS_GOOGLE_DOMAIN = SourceDescriptor(
    name="dns.google.domain",
    family="DNS",
    supported_kinds=frozenset({IdentifierKind.DOMAIN}),
    required_capability="osint.domain.passive",
    max_identifier_depth=3,
    priority=9,
    cost=SourceCost.FREE,
    trust_class=SourceTrust.DIRECT,
    rate_limit="PUBLIC_LIMITED",
    timeout_seconds=15.0,
    contract_status="EXECUTABLE",
    risk_class="PUBLIC_SOURCE",
    approved_by="Osa 2026-12-22",
    fixture_test_ref="tests/test_public_source_promotions.py",
    wrapper_ref="src/sherlock_osa/source_worker.py",
    version_pin="builtin-registry-v3",
)

HIBP_ACCOUNT = SourceDescriptor(
    name="hibp.account",
    family="EXPOSURE",
    supported_kinds=frozenset({IdentifierKind.EMAIL, IdentifierKind.PHONE}),
    required_capability="osint.exposure.lookup",
    max_identifier_depth=1,
    priority=5,
    cost=SourceCost.LOW,
    trust_class=SourceTrust.AUTHORITATIVE,
    requires_key=True,
    credential_env="HIBP_API_KEY",
    rate_limit="SUBSCRIPTION_DEFINED",
    timeout_seconds=15.0,
    identity_capable=False,
)

RDAP_DOMAIN = SourceDescriptor(
    name="rdap.domain",
    family="REGISTRATION",
    supported_kinds=frozenset({IdentifierKind.DOMAIN}),
    required_capability="osint.domain.passive",
    max_identifier_depth=3,
    priority=8,
    cost=SourceCost.FREE,
    trust_class=SourceTrust.AUTHORITATIVE,
    rate_limit="REGISTRY_DEFINED",
    timeout_seconds=20.0,
    # NOT promoted 2026-12-22: _rdap_lookup returns raw "entities", which may
    # carry registrant personal data. Promotion requires redaction first.
    contract_status="WRAPPED",
    risk_class="PERSONAL_DATA",
)

CRTSH_DOMAIN = SourceDescriptor(
    name="crtsh.domain",
    family="CERTIFICATE",
    supported_kinds=frozenset({IdentifierKind.DOMAIN}),
    required_capability="osint.domain.passive",
    max_identifier_depth=2,
    priority=12,
    cost=SourceCost.FREE,
    trust_class=SourceTrust.DIRECT,
    timeout_seconds=20.0,
    pivot_types=frozenset({IdentifierKind.DOMAIN}),
    contract_status="EXECUTABLE",
    risk_class="PUBLIC_SOURCE",
    approved_by="Osa 2026-12-22",
    fixture_test_ref="tests/test_public_source_promotions.py",
    wrapper_ref="src/sherlock_osa/source_worker.py",
    version_pin="builtin-registry-v3",
)

WAYBACK_URL = SourceDescriptor(
    name="wayback.url",
    family="ARCHIVE",
    supported_kinds=frozenset({IdentifierKind.URL}),
    required_capability="osint.url.trace",
    max_identifier_depth=3,
    priority=32,
    cost=SourceCost.FREE,
    trust_class=SourceTrust.ARCHIVE,
    timeout_seconds=25.0,
    pivot_types=frozenset({IdentifierKind.URL}),
    historical=True,
    contract_status="EXECUTABLE",
    risk_class="PUBLIC_SOURCE",
    approved_by="Osa 2026-12-22",
    fixture_test_ref="tests/test_public_source_promotions.py",
    wrapper_ref="src/sherlock_osa/source_worker.py",
    version_pin="builtin-registry-v3",
)

WAYBACK_DOMAIN = SourceDescriptor(
    name="wayback.domain",
    family="ARCHIVE",
    supported_kinds=frozenset({IdentifierKind.DOMAIN}),
    required_capability="osint.domain.passive",
    max_identifier_depth=2,
    priority=34,
    cost=SourceCost.FREE,
    trust_class=SourceTrust.ARCHIVE,
    timeout_seconds=25.0,
    pivot_types=frozenset({IdentifierKind.URL}),
    historical=True,
    contract_status="EXECUTABLE",
    risk_class="PUBLIC_SOURCE",
    approved_by="Osa 2026-12-22",
    fixture_test_ref="tests/test_public_source_promotions.py",
    wrapper_ref="src/sherlock_osa/source_worker.py",
    version_pin="builtin-registry-v3",
)

COMMONCRAWL_URL = SourceDescriptor(
    name="commoncrawl.url",
    family="ARCHIVE",
    supported_kinds=frozenset({IdentifierKind.URL}),
    required_capability="osint.url.trace",
    max_identifier_depth=3,
    priority=38,
    cost=SourceCost.FREE,
    trust_class=SourceTrust.ARCHIVE,
    timeout_seconds=25.0,
    pivot_types=frozenset({IdentifierKind.URL}),
    historical=True,
    contract_status="EXECUTABLE",
    risk_class="PUBLIC_SOURCE",
    approved_by="Osa 2026-12-22",
    fixture_test_ref="tests/test_public_source_promotions.py",
    wrapper_ref="src/sherlock_osa/source_worker.py",
    version_pin="builtin-registry-v3",
)

COMMONCRAWL_DOMAIN = SourceDescriptor(
    name="commoncrawl.domain",
    family="ARCHIVE",
    supported_kinds=frozenset({IdentifierKind.DOMAIN}),
    required_capability="osint.domain.passive",
    max_identifier_depth=2,
    priority=40,
    cost=SourceCost.FREE,
    trust_class=SourceTrust.ARCHIVE,
    timeout_seconds=25.0,
    pivot_types=frozenset({IdentifierKind.URL}),
    historical=True,
    contract_status="EXECUTABLE",
    risk_class="PUBLIC_SOURCE",
    approved_by="Osa 2026-12-22",
    fixture_test_ref="tests/test_public_source_promotions.py",
    wrapper_ref="src/sherlock_osa/source_worker.py",
    version_pin="builtin-registry-v3",
)


EMAILOSINT_EMAIL = SourceDescriptor(
    name="emailosint.email",
    family="IDENTITY",
    supported_kinds=frozenset({IdentifierKind.EMAIL}),
    required_capability="osint.email.lookup",
    max_identifier_depth=2,
    priority=6,
    cost=SourceCost.LOW,
    trust_class=SourceTrust.AGGREGATOR,
    requires_key=True,
    credential_env="EMAILOSINT_API_KEY",
    timeout_seconds=30.0,
    pivot_types=frozenset({IdentifierKind.DOMAIN, IdentifierKind.USERNAME}),
    identity_capable=True,
    contract_status="WRAPPED",
    risk_class="PERSONAL_DATA",
)

PHONE_METADATA = SourceDescriptor(
    name="phone.metadata",
    family="PHONE_METADATA",
    package="phonenumbers",
    expected_version="9.0.38",
    supported_kinds=frozenset({IdentifierKind.PHONE}),
    required_capability="osint.phone.metadata",
    max_identifier_depth=1,
    priority=15,
    cost=SourceCost.FREE,
    trust_class=SourceTrust.DIRECT,
    timeout_seconds=10.0,
    network_effect=False,
    contract_status="WRAPPED",
    risk_class="PERSONAL_DATA",
)


SOURCE_DESCRIPTORS = (
    HIBP_ACCOUNT,
    GRAVATAR_EMAIL,
    GITHUB_USERNAME,
    GITLAB_USERNAME,
    REDDIT_USERNAME,
    DOCKERHUB_USERNAME,
    KEYBASE_USERNAME,
    HACKERNEWS_USERNAME,
    DNS_GOOGLE_DOMAIN,
    RDAP_DOMAIN,
    CRTSH_DOMAIN,
    SOCIAL_MESH_USERNAME,
    HOLEHE,
    MAIGRET,
    WAYBACK_URL,
    WAYBACK_DOMAIN,
    COMMONCRAWL_URL,
    COMMONCRAWL_DOMAIN,
    EMAILOSINT_EMAIL,
    PHONE_METADATA,
)


def registry_health() -> dict[str, object]:
    sources = [descriptor.health() for descriptor in SOURCE_DESCRIPTORS]
    return {
        "registry_version": "v4",
        "truth_engine": "SHERLOCK_TRUTH_ENGINE_V4",
        "source_count": len(sources),
        "source_pack_version": "max2.1",
        "sources": sources,
        "all_dependencies_available": all(bool(source["available"]) for source in sources),
        "all_versions_pinned": all(bool(source["version_match"]) for source in sources),
        "ready_sources": sum(1 for source in sources if bool(source["ready"])),
        "credential_gated_sources": sum(1 for source in sources if bool(source["requires_key"])),
        "truth_contract": {
            "completed_is_found": False,
            "http_200_is_found": False,
            "same_username_is_same_person": False,
            "aggregator_duplicates_are_independent": False,
            "runtime_canary_required_for_network_truth": True,
        },
        "social_mesh": {
            "datasets": [
                {
                    "name": "WhatsMyName",
                    "commit": "ea7dcef44ad5706650932347856855a21f6b99af",
                    "license": "CC BY-SA 4.0",
                    "mode": "RUNTIME_REFERENCE_NOT_VENDORED",
                },
                {
                    "name": "Sherlock Project",
                    "commit": "376018708c0f6948d3f978a9ae2915024e794654",
                    "license": "MIT",
                    "mode": "RUNTIME_REFERENCE_NOT_VENDORED",
                },
            ],
            "guardrails": {
                "authenticated_sessions": False,
                "proxy_rotation": False,
                "captcha_bypass": False,
                "dataset_post_probes": "SKIPPED",
                "waf_interstitials": "BLOCKED_NOT_FOUND",
                "positive_canary": "REQUIRED_WHEN_REPRESENTABLE",
            },
        },
    }
