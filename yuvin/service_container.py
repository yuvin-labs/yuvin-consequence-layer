"""Consequence Layer product service container."""
from __future__ import annotations

import base64
import json
import hashlib
import inspect
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from yuvin.kernel.security.local_secret_storage import (
    LOCAL_SECRET_SCHEMA_VERSION,
    local_secret_backend,
    protect_secret,
    unprotect_secret,
)
from yuvin.kernel.action_command_journal import SQLiteActionCommandJournal
from yuvin.kernel.action_authority_adapter import ProofCarryingActionAuthorityService
from yuvin.kernel.action_authority_closure import CanonicalAuthorityClosureService
from yuvin.kernel.action_authority_store import SQLiteActionAuthorityStore
from yuvin.kernel.action_command_service import (
    ActionCommandService,
    FailClosedAuthorityService,
)
from yuvin.kernel.action_command_work import (
    CompensationCommandOwner,
    ReadbackCommandOwner,
    SQLiteActionCommandWorkQueue,
)
from yuvin.kernel.canonical_action_flow import (
    CanonicalActionFlowService,
    CanonicalActionRuntimeBinding,
    CanonicalActionRuntimeRegistry,
)
from yuvin.kernel.action_closure_runtime import (
    CanonicalCompensationStartKernel,
    CanonicalLocalClosureWorkerRuntime,
    CanonicalReadbackRetryKernel,
    CanonicalSettlementWatcherKernel,
    CompensationProgramRegistry,
    SQLiteClosureEvidenceStore,
    SQLiteRecoveryCaseStore,
    TrustedSourceReaderRegistry,
)
from yuvin.kernel.action_delayed_consequences import (
    CanonicalActionDelayedConsequenceService,
)
from yuvin.kernel.action_artifact_store import SQLiteActionArtifactRegistry
from yuvin.kernel.action_descriptor_store import SQLiteActionDescriptorStore
from yuvin.kernel.action_execution_attempts import CanonicalActionExecutionMembrane
from yuvin.kernel.action_execution_context import CanonicalExecutionContext
from yuvin.kernel.action_governance_context import (
    GovernanceContextCompilerV2,
    SQLiteGovernanceActionBindingStore,
)
from yuvin.kernel.action_proposal_intake import CanonicalProposalIntakeService, SQLiteProposalIntakeStore
from yuvin.kernel.action_proof_holds import SQLiteProofHoldStore
from yuvin.kernel.action_query_service import ActionQueryService
from yuvin.kernel.action_readback_transitions import (
    CanonicalActionReadbackTransitionService,
)
from yuvin.kernel.action_reservations import CanonicalConsequenceReservationService
from yuvin.kernel.action_persistence_bundle import YuvinPersistenceBundle
from yuvin.kernel.action_packs.runtime_assembler import (
    ActionPackRuntimeAssembler,
    ActionPackRuntimeAssemblyReportV1,
)
from yuvin.kernel.action_packs.runtime_factories import (
    InMemoryActionPackRuntimeFactoryRegistry,
)
from yuvin.kernel.action_packs.connection_activation import (
    ActionPackConnectionActivationService,
)
from yuvin.kernel.action_packs.qualification_runner import (
    ActionPackQualificationApiRunner,
    ActionPackQualificationRunner,
)
from yuvin.kernel.consequence_passport_issuance_ledger import (
    SQLiteConsequencePassportIssuanceLedger,
)
from yuvin.kernel.consequence_passport_issuance_service import (
    ConsequencePassportIssuerConfigurationV1,
    SQLiteConsequencePassportIssuanceServiceV2,
)
from yuvin.kernel.consequence_passport_issuance_worker import (
    RetryableConsequencePassportIssuanceError,
    SQLiteConsequencePassportIssuanceWorkerV2,
)
from yuvin.kernel.consequence_passport_signing_v2 import (
    ConsequencePassportTrustBundleV2,
    ConsequencePassportTrustKeyV2,
    DevelopmentEd25519PassportSignerV2,
    issue_consequence_passport_envelope_v2,
    verify_consequence_passport_envelope_v2,
)
from yuvin.kernel.consequence_assurance_profiles import (
    SQLiteConsequenceAssuranceProfileStore,
)
from yuvin.kernel.consequence_passport_claim_records import (
    SQLiteConsequencePassportClaimStore,
)
from yuvin.kernel.consequence_passport_reconciliation_gate import (
    PassportReconciliationReadbackGateV2,
)
from yuvin.kernel.consequence_passport_snapshot import (
    SQLiteCanonicalConsequenceSnapshotReader,
)
from yuvin.kernel.action_trusted_evidence_sources import SQLiteTrustedEvidenceSourceResolver
from yuvin.kernel.action_transition_artifacts import (
    DurableCompositeArtifactResolver,
    SafeSelfResolvingArtifactResolver,
)
from yuvin.kernel.action_transition_service import CanonicalActionTransitionService
from yuvin.kernel.connector_bundle_registry import SQLiteConnectorBundleRegistry
from yuvin.kernel.connector_contract_registry import (
    production_connector_contract_registry,
)
from yuvin.kernel.connector_connections import (
    ConnectorCredentialBroker,
    EncryptedDeveloperSecretProvider,
    SQLiteConnectionBindingStore,
)
from yuvin.kernel.connector_consequence_profiles import (
    ConnectorActionQualificationV1,
    ConnectorQualificationActivationContextV1,
    DurableActionArtifactQualificationEvidenceResolver,
    SQLiteConnectorActionQualificationRegistry,
)
from yuvin.connectors.github.runtime_binding import (
    github_close_issue_runtime_factory,
    github_create_issue_runtime_factory,
)
from yuvin.connectors.stripe.runtime_binding import (
    stripe_refund_runtime_factory,
)
from yuvin.kernel.action_proposal_intake_contracts import (
    sha256_payload,
)
from yuvin.kernel.connector_worker import (
    CanonicalWorkerExecutorBridge,
    DispatchCapabilityAuthority,
    GovernedConnectorAdapterRegistry,
    GovernedConnectorExecutorRegistry,
    LocalConnectorWorker,
    SQLiteCanonicalDispatchStateValidator,
    SQLiteDispatchReplayStore,
)
from yuvin.kernel.governed_configuration_mutations import (
    GovernedConfigurationMutationService,
    SQLiteGovernedConfigurationCommandStore,
    SQLiteTenantGovernanceConstitutionStore,
)
from yuvin.kernel.product_control_plane import SQLiteProductControlPlaneStore, YuvinProductControlPlaneService
from yuvin.kernel.product_trust_contracts import SQLiteProductTrustRegistry, YuvinProductTrustService
from yuvin.kernel.productization_contracts import SQLiteProductizationRegistry, YuvinProductizationService
from yuvin.connectors.stripe.webhook_ingress_v2 import (
    SQLiteStripeWebhookIngressV2,
)
from yuvin.app_settings import YuvinAppSettings
from yuvin.consequence_passport_operator import ConsequencePassportOperatorService
from yuvin.operator.action_service import YuvinActionServices
from yuvin.operator.console_command_descriptors import ConsoleCommandDescriptorIssuer
from yuvin.operator.product_control_command_descriptors import (
    ProductControlCommandDescriptorError,
    ProductControlCommandDescriptorIssuer,
)
from yuvin.operator.services import (
    YuvinOperatorProductControlPlane,
    YuvinOperatorServices,
    YuvinProductControlDependencies,
)


SERVICE_CONTAINER_SCHEMA_VERSION = "yuvin.service_container.v1"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: Any) -> datetime:
    if isinstance(value, datetime):
        selected = value
    else:
        selected = datetime.fromisoformat(
            str(value or "").replace("Z", "+00:00")
        )
    if selected.tzinfo is None:
        selected = selected.replace(tzinfo=timezone.utc)
    return selected.astimezone(timezone.utc)


def _local_runtime_trust_seed(settings: YuvinAppSettings) -> str:
    """Stable local/test trust scope for deterministic development keys.

    This deliberately excludes the full ``settings_hash`` because that hash
    includes mutable installation-profile observations.  A daemon PID file,
    transient log, or other state-root noise must not rotate local/test keys
    and strand already-committed governance, dispatch, or qualification
    records.  Production deployments do not use this seed; they must inject
    managed root material.
    """

    return sha256_payload(
        {
            "schema_version": "yuvin.local_runtime_trust_scope.v1",
            "profile_id": settings.profile_id,
            "surface_mode": settings.surface_mode,
            "reader_mode": settings.reader_mode,
            "auth_mode": settings.auth_mode,
            "tenant_id": settings.tenant_id,
            "qualification_environment_id": settings.qualification_environment_id,
            "storage_backend": settings.storage_backend,
            "postgres_schema": settings.postgres_schema,
            "postgres_configured": bool(settings.postgres_dsn),
            "action_writer_policy": settings.action_writer_policy.to_diagnostics(),
        }
    )


@dataclass(frozen=True)
class _ActionPackAwareConnectorContractRegistry:
    """Resolve active tenant Action Pack contracts before built-in contracts."""

    base_registry: Any
    bundle_registry: Any
    tenant_id: str
    environment_id: str

    def _active_bundle_snapshots(self) -> dict[tuple[str, str], Any]:
        try:
            bundles = self.bundle_registry.list_active(
                tenant_id=self.tenant_id,
                environment_id=self.environment_id,
            )
        except Exception:
            return {}
        snapshots: dict[tuple[str, str], Any] = {}
        for bundle in bundles:
            for contract in getattr(bundle, "action_contracts", ()) or ():
                snapshots[
                    (
                        str(getattr(contract, "connector_id", "")).strip(),
                        str(getattr(contract, "action_type", "")).strip(),
                    )
                ] = contract
        return {
            key: value
            for key, value in snapshots.items()
            if key[0] and key[1]
        }

    def resolve(
        self,
        connector_id: str,
        action_type: str,
        *,
        connector_release_id: str = "",
        connector_spec_hash: str = "",
    ) -> Any:
        key = (
            str(connector_id or "").strip(),
            str(action_type or "").strip(),
        )
        active = self._active_bundle_snapshots().get(key)
        if active is not None:
            release = str(connector_release_id or "").strip()
            spec_hash = str(connector_spec_hash or "").strip()
            if (
                (not release or release == active.connector_release_id)
                and (not spec_hash or spec_hash == active.connector_spec_hash)
            ):
                return active
        return self.base_registry.resolve(
            connector_id,
            action_type,
            connector_release_id=connector_release_id,
            connector_spec_hash=connector_spec_hash,
        )

    def snapshots(self) -> tuple[Any, ...]:
        active = self._active_bundle_snapshots()
        base = [
            snapshot
            for snapshot in self.base_registry.snapshots()
            if (
                str(getattr(snapshot, "connector_id", "")).strip(),
                str(getattr(snapshot, "action_type", "")).strip(),
            )
            not in active
        ]
        combined = base + list(active.values())
        return tuple(
            sorted(
                combined,
                key=lambda item: (
                    str(getattr(item, "connector_id", "")),
                    str(getattr(item, "action_type", "")),
                    str(getattr(item, "connector_release_id", "")),
                ),
            )
        )


@dataclass(frozen=True)
class _DeploymentQualificationActivationContextResolver:
    """Resolve activation only from the immutable release and live binding."""

    environment_id: str
    tested_source_commit: str
    tested_package_hash: str
    connection_binding_store: Any = field(compare=False, repr=False)
    clock: Callable[[], Any] = field(compare=False, repr=False)

    def __call__(
        self,
        record: ConnectorActionQualificationV1,
    ) -> ConnectorQualificationActivationContextV1:
        if (
            not self.tested_source_commit
            or not self.tested_package_hash
        ):
            raise ValueError(
                "connector_qualification.activation_release_context_missing"
            )
        if record.environment_id != self.environment_id:
            raise ValueError(
                "connector_qualification.activation_environment_mismatch"
            )
        try:
            binding = self.connection_binding_store.get_by_binding_hash(
                tenant_id=record.tenant_id,
                binding_hash=record.connection_binding_hash,
            )
        except (KeyError, ValueError) as exc:
            raise ValueError(
                "connector_qualification.connection_binding_not_current"
            ) from exc
        if (
            binding.status != "ready"
            or binding.scope_drift
            or set(binding.granted_scopes) != set(binding.required_scopes)
        ):
            raise ValueError(
                "connector_qualification.connection_scope_not_current"
            )
        if _as_utc(self.clock()) >= _as_utc(binding.expires_at):
            raise ValueError(
                "connector_qualification.connection_binding_expired"
            )
        if (
            binding.connector_id != record.profile.connector_id
            or binding.connector_release_id
            != record.profile.connector_release_id
            or binding.external_authority_domain_id
            != record.external_authority_domain_id
        ):
            raise ValueError(
                "connector_qualification.connection_identity_drift"
            )
        provider_account_scope_hash = sha256_payload(
            {
                "authority_domain": binding.external_authority_domain_id,
                "allowed_resources": sorted(binding.allowed_resources),
            }
        )
        credential_scope_hash = sha256_payload(
            {"scopes": sorted(binding.granted_scopes)}
        )
        return ConnectorQualificationActivationContextV1(
            tested_source_commit=self.tested_source_commit,
            tested_package_hash=self.tested_package_hash,
            connection_binding_hash=binding.binding_hash,
            provider_account_scope_hash=provider_account_scope_hash,
            credential_scope_hash=credential_scope_hash,
        )


def _resolve_qualification_secret(
    reference: str,
    *,
    injected_resolver: Callable[[str], Any] | None,
) -> bytes:
    if injected_resolver is not None:
        value = injected_resolver(reference)
    elif reference.startswith("env://"):
        value = os.environ.get(reference[6:])
    else:
        value = None
    if isinstance(value, str):
        material = value.encode("utf-8")
    elif isinstance(value, bytes):
        material = value
    else:
        material = b""
    if len(material) < 32:
        raise ValueError(
            "connector_qualification.trust_root_secret_unavailable"
        )
    return material


def _resolve_qualification_root_map(
    references: tuple[tuple[str, str], ...],
    *,
    injected_resolver: Callable[[str], Any] | None,
) -> dict[str, bytes]:
    return {
        key_id: _resolve_qualification_secret(
            reference,
            injected_resolver=injected_resolver,
        )
        for key_id, reference in references
    }


@dataclass(frozen=True)
class TrustedPrincipalProvider:
    auth_mode: str
    provider_id: str = ""
    ready: bool = True
    principal_resolver: Callable[[Any], Any | None] | None = field(default=None, compare=False, repr=False)

    def resolve_principal(self, request: Any) -> Any | None:
        if self.principal_resolver is None:
            return None
        return self.principal_resolver(request)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "yuvin.trusted_principal_provider.v1",
            "auth_mode": self.auth_mode,
            "provider_id": self.provider_id,
            "ready": self.ready,
            "resolver_configured": self.principal_resolver is not None,
            "secret_values": "<never emitted>",
        }


class _DevelopmentPassportSimulatedCrash(BaseException):
    """Controlled crash boundary used only by the CP10 recovery campaign."""


class _DevelopmentPassportFrozenPayloadIssuer:
    def __init__(
        self,
        *,
        signer: DevelopmentEd25519PassportSignerV2,
        trust_bundle: ConsequencePassportTrustBundleV2,
        transient_failures: int = 0,
        crash_after_signing: bool = False,
    ) -> None:
        self._signer = signer
        self._trust_bundle = trust_bundle
        self._transient_failures = int(transient_failures)
        self._crash_after_signing = bool(crash_after_signing)

    def issue_frozen_payload(self, payload: Any) -> dict[str, Any]:
        if self._transient_failures > 0:
            self._transient_failures -= 1
            raise RetryableConsequencePassportIssuanceError(
                "development signer unavailable"
            )
        envelope = issue_consequence_passport_envelope_v2(
            payload=payload,
            signer=self._signer,
            pinned_trust_bundle=self._trust_bundle,
        )
        if self._crash_after_signing:
            self._crash_after_signing = False
            raise _DevelopmentPassportSimulatedCrash()
        return dict(envelope)


def _development_passport_signing_material(
    state_root: Path,
) -> tuple[
    DevelopmentEd25519PassportSignerV2,
    ConsequencePassportTrustBundleV2,
    Path,
]:
    """Load one protected local development key and separate public bundle."""

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    purpose = "yuvin.consequence_passport.development.ed25519.v2"
    if local_secret_backend() != "windows_dpapi":
        raise RuntimeError("passport.development_signing_backend_unavailable")

    signing_root = Path(state_root) / "consequence_passport" / "development"
    private_path = signing_root / "ed25519-private.protected.json"
    trust_path = signing_root / "trust-bundle.v2.json"
    signing_root.mkdir(parents=True, exist_ok=True)

    def load_protected_key() -> bytes:
        try:
            protected_key = json.loads(private_path.read_text(encoding="utf-8"))
        except (OSError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise RuntimeError(
                "passport.development_signing_material_protection_invalid"
            ) from exc
        if (
            not isinstance(protected_key, dict)
            or set(protected_key)
            != {"schema_version", "backend", "purpose", "ciphertext"}
            or protected_key.get("schema_version") != LOCAL_SECRET_SCHEMA_VERSION
            or protected_key.get("backend") != "windows_dpapi"
            or protected_key.get("purpose") != purpose
            or not isinstance(protected_key.get("ciphertext"), str)
            or not protected_key["ciphertext"]
        ):
            raise RuntimeError(
                "passport.development_signing_material_protection_invalid"
            )
        try:
            protected_payload = json.loads(
                unprotect_secret(protected_key, purpose=purpose)
            )
            if (
                not isinstance(protected_payload, dict)
                or set(protected_payload) != {"purpose", "private_key_b64url"}
                or protected_payload.get("purpose") != purpose
                or not isinstance(
                    protected_payload.get("private_key_b64url"), str
                )
            ):
                raise ValueError("passport key purpose binding invalid")
            encoded_key = protected_payload["private_key_b64url"]
            return base64.b64decode(
                encoded_key.encode("ascii"), altchars=b"-_", validate=True
            )
        except (OSError, TypeError, ValueError, UnicodeError) as exc:
            raise RuntimeError(
                "passport.development_signing_material_invalid"
            ) from exc

    if private_path.exists():
        key_bytes = load_protected_key()
    else:
        key_bytes = Ed25519PrivateKey.generate().private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        protected_payload = json.dumps(
            {
                "private_key_b64url": base64.urlsafe_b64encode(key_bytes).decode(
                    "ascii"
                ),
                "purpose": purpose,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        protected_key = protect_secret(
            protected_payload,
            purpose=purpose,
        )
        if (
            not isinstance(protected_key, dict)
            or set(protected_key)
            != {"schema_version", "backend", "purpose", "ciphertext"}
            or protected_key.get("schema_version") != LOCAL_SECRET_SCHEMA_VERSION
            or protected_key.get("backend") != "windows_dpapi"
            or protected_key.get("purpose") != purpose
            or not isinstance(protected_key.get("ciphertext"), str)
            or not protected_key["ciphertext"]
        ):
            raise RuntimeError("passport.development_signing_backend_unavailable")
        protected_key_json = json.dumps(
            protected_key,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        try:
            descriptor = os.open(
                str(private_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
            )
        except FileExistsError:
            key_bytes = load_protected_key()
        else:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(protected_key_json)
            try:
                os.chmod(private_path, 0o600)
            except OSError:
                pass
    if len(key_bytes) != 32:
        raise RuntimeError("passport.development_signing_material_invalid")
    try:
        private_key = Ed25519PrivateKey.from_private_bytes(key_bytes)
    except ValueError as exc:
        raise RuntimeError("passport.development_signing_material_invalid") from exc
    signer = DevelopmentEd25519PassportSignerV2(
        key_id="yuvin-development-passport-ed25519-v2",
        private_key=private_key,
    )
    bundle = ConsequencePassportTrustBundleV2(
        bundle_id="yuvin-development-passport-v2",
        version="v1",
        issuer_namespace="yuvin",
        environment="development",
        keys=(
            ConsequencePassportTrustKeyV2(
                key_id=signer.key_id,
                algorithm="Ed25519",
                public_key=signer.public_key_b64url(),
                assurance_level="development",
                status="active",
                valid_from="2026-01-01T00:00:00Z",
            ),
        ),
    )
    rendered = json.dumps(bundle.to_dict(), sort_keys=True, separators=(",", ":"))
    if trust_path.exists():
        try:
            existing = ConsequencePassportTrustBundleV2.from_mapping(
                json.loads(trust_path.read_text(encoding="utf-8"))
            )
        except (OSError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise RuntimeError("passport.development_trust_bundle_invalid") from exc
        if existing.to_dict() != bundle.to_dict():
            raise RuntimeError("passport.development_trust_bundle_mismatch")
    else:
        trust_path.write_text(rendered, encoding="utf-8")
    return signer, bundle, trust_path


@dataclass
class ServiceLifecycle:
    settings: YuvinAppSettings
    shutdown_callbacks: tuple[Callable[[], Any], ...] = ()
    startup_count: int = 0
    shutdown_count: int = 0
    startup_receipts: list[dict[str, Any]] = field(default_factory=list)
    shutdown_receipts: list[dict[str, Any]] = field(default_factory=list)
    startup_gate_report: dict[str, Any] = field(default_factory=dict)
    resources_closed: bool = False

    async def startup(self) -> None:
        from yuvin.production_doctor import enforce_runtime_startup_gate

        self.startup_gate_report = enforce_runtime_startup_gate(settings=self.settings)
        self.startup_count += 1
        self.startup_receipts.append(
            {
                "schema_version": "yuvin.app_startup.v1",
                "profile_id": self.settings.profile_id,
                "surface_mode": self.settings.surface_mode,
                "reader_mode": self.settings.reader_mode,
                "action_writer_policy": self.settings.action_writer_policy.to_diagnostics(),
                "identity_mode": self.settings.auth_mode,
                "startup_gate_ok": bool(self.startup_gate_report.get("ok")),
                "secret_values": "<never emitted>",
            }
        )

    async def shutdown(self) -> None:
        if not self.resources_closed:
            for callback in self.shutdown_callbacks:
                result = callback()
                if inspect.isawaitable(result):
                    await result
            self.resources_closed = True
        self.shutdown_count += 1
        self.shutdown_receipts.append(
            {
                "schema_version": "yuvin.app_shutdown.v1",
                "profile_id": self.settings.profile_id,
                "surface_mode": self.settings.surface_mode,
            }
        )


@dataclass(frozen=True)
class YuvinServiceOverrides:
    action_store: Any | None = None
    persistence_bundle: YuvinPersistenceBundle | None = None
    connector_contract_registry: Any | None = None
    principal_provider: TrustedPrincipalProvider | None = None
    clock: Callable[[], Any] | None = None
    stripe_webhook_binding_provider: Callable[[str], Any] | None = None
    source_reader_registry: TrustedSourceReaderRegistry | None = None
    compensation_program_registry: CompensationProgramRegistry | None = None
    connector_secret_providers: dict[str, Any] | None = None
    qualification_secret_resolver: Callable[[str], Any] | None = field(
        default=None,
        compare=False,
        repr=False,
    )
    proof_carrying_memory_bridge: Any | None = field(
        default=None,
        compare=False,
        repr=False,
    )
    evidence_requirement_resolver: Callable[..., Any] | None = field(
        default=None,
        compare=False,
        repr=False,
    )
    consequence_assurance_profile_store: Any | None = None
    consequence_assurance_profile_resolver: Callable[..., Any] | None = None
    consequence_passport_claim_store: Any | None = None
    proposal_guard_decision_factory: Callable[..., Any] | None = None
    enable_development_passport_worker: bool = False
    development_passport_signer_transient_failures: int = 0
    development_passport_crash_after_signing: bool = False


@dataclass
class YuvinServiceContainer:
    settings: YuvinAppSettings
    governance_profile_id: Literal["governance"]
    persistence_bundle: YuvinPersistenceBundle | None
    action_store: Any
    artifact_registry: Any
    artifact_resolver: Any
    action_authority_store: Any
    action_authority_closure_service: CanonicalAuthorityClosureService
    governance_action_binding_store: Any
    governance_context_compiler: GovernanceContextCompilerV2
    action_authority_service: Any
    authority_enforcement_mode: str
    transition_service: CanonicalActionTransitionService
    descriptor_store: Any
    connector_contract_registry: Any
    proposal_intake_store: Any
    trusted_evidence_source_resolver: Any
    consequence_assurance_profile_store: SQLiteConsequenceAssuranceProfileStore | None
    consequence_passport_claim_store: SQLiteConsequencePassportClaimStore | None
    consequence_passport_reconciliation_gate: PassportReconciliationReadbackGateV2 | None
    proposal_intake_service: CanonicalProposalIntakeService
    proof_hold_store: Any
    command_journal: Any
    command_work_queue: Any
    event_inbox: Any
    process_lease_store: Any | None
    internal_outbox_consumer: Any | None
    dead_letter_intervention_store: Any | None
    readback_transition_service: CanonicalActionReadbackTransitionService
    delayed_consequence_service: CanonicalActionDelayedConsequenceService
    source_reader_registry: TrustedSourceReaderRegistry
    recovery_case_store: Any
    closure_evidence_store: Any
    compensation_program_registry: CompensationProgramRegistry
    settlement_kernel: CanonicalSettlementWatcherKernel
    closure_worker_runtime: CanonicalLocalClosureWorkerRuntime
    readback_owner: ReadbackCommandOwner
    compensation_owner: CompensationCommandOwner
    action_reservation_service: CanonicalConsequenceReservationService
    action_execution_service: CanonicalActionExecutionMembrane
    governed_connector_adapter_registry: GovernedConnectorAdapterRegistry
    governed_connector_executor_registry: GovernedConnectorExecutorRegistry
    connector_connection_store: Any
    connector_credential_broker: ConnectorCredentialBroker
    action_pack_connection_activation_service: ActionPackConnectionActivationService
    dispatch_capability_authority: DispatchCapabilityAuthority | None
    dispatch_replay_store: Any
    dispatch_state_validator: SQLiteCanonicalDispatchStateValidator
    dispatch_enforcement_mode: str
    connector_action_qualification_registry: Any
    connector_qualification_evidence_resolver: Any | None
    connector_qualification_activation_context_resolver: Any | None
    connector_qualification_root_roles_separated: bool
    connector_qualification_enforcement_mode: str
    action_query_service: ActionQueryService
    action_command_service: ActionCommandService
    canonical_action_runtime_registry: CanonicalActionRuntimeRegistry
    canonical_action_flow_service: CanonicalActionFlowService
    action_pack_runtime_factory_registry: InMemoryActionPackRuntimeFactoryRegistry
    action_pack_runtime_assembler: ActionPackRuntimeAssembler
    action_pack_runtime_readiness: ActionPackRuntimeAssemblyReportV1
    action_pack_qualification_runner: Any | None
    proof_carrying_memory_bridge: Any | None
    connector_bundle_registry: SQLiteConnectorBundleRegistry
    product_control_store: Any
    product_control_plane: YuvinProductControlPlaneService
    tenant_governance_constitution_store: Any
    governed_configuration_command_store: Any
    governed_configuration_mutation_service: GovernedConfigurationMutationService
    product_trust_registry: Any
    product_trust_service: YuvinProductTrustService
    productization_registry: SQLiteProductizationRegistry
    productization_service: YuvinProductizationService
    consequence_passport_service: ConsequencePassportOperatorService | None
    consequence_passport_issuance_worker: SQLiteConsequencePassportIssuanceWorkerV2 | None
    consequence_passport_trust_bundle_path: Path | None
    stripe_webhook_ingress: SQLiteStripeWebhookIngressV2
    stripe_webhook_binding_provider: Callable[[str], Any] | None
    action_writer_policy: Any
    principal_provider: TrustedPrincipalProvider
    lifecycle: ServiceLifecycle
    schema_version: str = SERVICE_CONTAINER_SCHEMA_VERSION

    @classmethod
    def build(
        cls,
        settings: YuvinAppSettings,
        *,
        overrides: YuvinServiceOverrides | None = None,
    ) -> "YuvinServiceContainer":
        from yuvin.kernel.product_readiness import (
            runtime_mode_from_env,
        )

        selected_overrides = overrides or YuvinServiceOverrides()
        runtime_mode = runtime_mode_from_env()
        qualification_environment = (
            settings.qualification_environment_id.casefold()
        )
        if (
            runtime_mode == "single_tenant_pilot"
            and qualification_environment == "development"
        ):
            raise ValueError(
                "pilot runtime requires a non-development qualification environment"
            )
        if (
            runtime_mode == "production"
            and qualification_environment != "production"
        ):
            raise ValueError(
                "production runtime requires qualification environment=production"
            )
        principal_provider = _build_principal_provider(
            settings,
            selected_overrides.principal_provider,
        )
        if settings.profile_id != "governance":
            raise ValueError("Consequence Layer service composition requires profile_id=governance")
        persistence_bundle = selected_overrides.persistence_bundle
        if persistence_bundle is None and selected_overrides.action_store is None:
            if settings.storage_backend == "postgresql":
                persistence_bundle = YuvinPersistenceBundle.postgresql(
                    settings.postgres_dsn,
                    schema=settings.postgres_schema,
                    allow_direct_product_trust_activation=False,
                )
            else:
                persistence_bundle = YuvinPersistenceBundle.sqlite(
                    settings.action_db_path,
                    allow_direct_product_trust_activation=False,
                )
        action_store = (
            persistence_bundle.action_store
            if persistence_bundle is not None
            else selected_overrides.action_store
        )
        artifact_registry = (
            persistence_bundle.artifact_registry
            if persistence_bundle is not None
            else SQLiteActionArtifactRegistry(settings.action_db_path)
        )
        artifact_resolver = DurableCompositeArtifactResolver(
            durable=artifact_registry,
            fallback=SafeSelfResolvingArtifactResolver(),
        )
        action_authority_store = (
            persistence_bundle.authority_store
            if persistence_bundle is not None
            else SQLiteActionAuthorityStore(settings.action_db_path)
        )
        action_authority_closure_service = CanonicalAuthorityClosureService(
            store=action_authority_store,
            clock=selected_overrides.clock or _utc_now,
            issuer_key_id=os.environ.get("YUVIN_AUTHORITY_SIGNING_KEY_ID") or "yuvin-local-authority-key",
        )
        product_trust_registry = (
            persistence_bundle.product_trust_registry
            if persistence_bundle is not None
            else SQLiteProductTrustRegistry(
                settings.action_db_path,
                allow_direct_activation=False,
            )
        )
        product_trust_service = YuvinProductTrustService(product_trust_registry)
        governance_action_binding_store = (
            persistence_bundle.governance_action_binding_store
            if persistence_bundle is not None
            else SQLiteGovernanceActionBindingStore(settings.action_db_path)
        )
        connector_bundle_registry = SQLiteConnectorBundleRegistry(
            settings.action_db_path
        )
        product_control_store = (
            persistence_bundle.product_control_store
            if persistence_bundle is not None
            else SQLiteProductControlPlaneStore(settings.action_db_path)
        )
        product_control_plane = YuvinOperatorProductControlPlane(
            product_control_store
        )
        _project_connector_bundles_from_product_control(
            product_control_store=product_control_store,
            connector_bundle_registry=connector_bundle_registry,
            tenant_id=settings.tenant_id,
            environment_id=settings.qualification_environment_id,
        )
        base_connector_contract_registry = (
            selected_overrides.connector_contract_registry
            or production_connector_contract_registry()
        )
        connector_contract_registry = _ActionPackAwareConnectorContractRegistry(
            base_registry=base_connector_contract_registry,
            bundle_registry=connector_bundle_registry,
            tenant_id=settings.tenant_id,
            environment_id=settings.qualification_environment_id,
        )
        proposal_intake_store = (
            persistence_bundle.proposal_intake_store
            if persistence_bundle is not None
            else SQLiteProposalIntakeStore(settings.action_db_path)
        )
        transition_service = CanonicalActionTransitionService(
            store=action_store,
            artifact_resolver=artifact_resolver,
        )
        governance_context_compiler = GovernanceContextCompilerV2(
            binding_store=governance_action_binding_store,
            product_trust_registry=product_trust_registry,
            connector_contract_registry=connector_contract_registry,
            proposal_store=proposal_intake_store,
            authority_store=action_authority_store,
            closure_service=action_authority_closure_service,
            environment=settings.qualification_environment_id,
            transition_reader=transition_service,
            clock=selected_overrides.clock or _utc_now,
        )
        authority_signing_key = (os.environ.get("YUVIN_AUTHORITY_ATTESTATION_SIGNING_KEY") or "").encode("utf-8")
        authority_signing_key_id = str(os.environ.get("YUVIN_AUTHORITY_SIGNING_KEY_ID") or "").strip()
        if settings.auth_mode in {"local_token", "test"}:
            local_authority_key = hashlib.sha256(
                (
                    "yuvin-loopback-local-authority:"
                    + _local_runtime_trust_seed(settings)
                ).encode("utf-8")
            ).digest()
            action_authority_service = ProofCarryingActionAuthorityService(
                closure_service=action_authority_closure_service,
                attestation_signing_key=local_authority_key,
                issuer_key_id=(
                    authority_signing_key_id
                    or "yuvin-loopback-local-authority-key"
                ),
                require_identity_assurance=False,
                context_compiler=governance_context_compiler,
                clock=selected_overrides.clock or _utc_now,
            )
            authority_enforcement_mode = "proof_carrying_v2_local_evaluation"
        elif len(authority_signing_key) >= 32 and authority_signing_key_id:
            action_authority_service = ProofCarryingActionAuthorityService(
                closure_service=action_authority_closure_service,
                attestation_signing_key=authority_signing_key,
                issuer_key_id=authority_signing_key_id,
                require_identity_assurance=True,
                context_compiler=governance_context_compiler,
                clock=selected_overrides.clock or _utc_now,
            )
            authority_enforcement_mode = "proof_carrying_v2"
        else:
            action_authority_service = FailClosedAuthorityService()
            authority_enforcement_mode = "blocked_missing_deployment_authority_key"
        if isinstance(action_authority_service, ProofCarryingActionAuthorityService):
            transition_service.set_authorization_evidence_validator(
                action_authority_service
            )
        descriptor_store = (
            persistence_bundle.action_descriptor_store
            if persistence_bundle is not None
            else SQLiteActionDescriptorStore(settings.action_db_path)
        )
        trusted_evidence_source_resolver = (
            persistence_bundle.trusted_evidence_source_resolver
            if persistence_bundle is not None
            else SQLiteTrustedEvidenceSourceResolver(settings.action_db_path)
        )
        proof_carrying_memory_bridge = (
            selected_overrides.proof_carrying_memory_bridge
        )
        if proof_carrying_memory_bridge is not None and not callable(
            getattr(proof_carrying_memory_bridge, "advance", None)
        ):
            raise TypeError("proof_carrying_memory_bridge.advance_required")
        evidence_requirement_resolver = selected_overrides.evidence_requirement_resolver
        if evidence_requirement_resolver is None:
            evidence_requirement_resolver = (
                getattr(
                    proof_carrying_memory_bridge,
                    "evidence_requirement_resolver",
                    None,
                )
                if proof_carrying_memory_bridge is not None
                else None
            )
        if evidence_requirement_resolver is not None and not callable(
            evidence_requirement_resolver
        ):
            raise TypeError("proof_carrying_memory_bridge.requirement_resolver_required")
        passport_assurance_parts = (
            selected_overrides.consequence_assurance_profile_store,
            selected_overrides.consequence_assurance_profile_resolver,
            selected_overrides.consequence_passport_claim_store,
            selected_overrides.proposal_guard_decision_factory,
        )
        if any(value is not None for value in passport_assurance_parts) and not all(
            value is not None for value in passport_assurance_parts
        ):
            raise ValueError("consequence_passport_assurance.configuration_incomplete")
        consequence_assurance_profile_store: SQLiteConsequenceAssuranceProfileStore | None = None
        consequence_passport_claim_store: SQLiteConsequencePassportClaimStore | None = None
        consequence_passport_reconciliation_gate: PassportReconciliationReadbackGateV2 | None = None
        if all(value is not None for value in passport_assurance_parts):
            if settings.storage_backend != "sqlite":
                raise ValueError("consequence_passport_assurance.sqlite_only")
            consequence_assurance_profile_store = (
                selected_overrides.consequence_assurance_profile_store
            )
            consequence_passport_claim_store = (
                selected_overrides.consequence_passport_claim_store
            )
            if not isinstance(
                consequence_assurance_profile_store,
                SQLiteConsequenceAssuranceProfileStore,
            ):
                raise TypeError(
                    "consequence_passport_assurance.profile_store_required"
                )
            if not isinstance(
                consequence_passport_claim_store,
                SQLiteConsequencePassportClaimStore,
            ):
                raise TypeError(
                    "consequence_passport_assurance.claim_store_required"
                )
            expected_domain = Path(settings.action_db_path).resolve()
            if (
                Path(consequence_assurance_profile_store.path).resolve()
                != expected_domain
                or Path(consequence_passport_claim_store.path).resolve()
                != expected_domain
            ):
                raise ValueError(
                    "consequence_passport_assurance.store_domain_mismatch"
                )
            if not callable(
                selected_overrides.consequence_assurance_profile_resolver
            ):
                raise TypeError(
                    "consequence_passport_assurance.profile_resolver_required"
                )
            if not callable(selected_overrides.proposal_guard_decision_factory):
                raise TypeError(
                    "consequence_passport_assurance.guard_factory_required"
                )
            consequence_passport_reconciliation_gate = (
                PassportReconciliationReadbackGateV2(
                    action_store=action_store,
                    assurance_profile_store=consequence_assurance_profile_store,
                    claim_store=consequence_passport_claim_store,
                )
            )
        proposal_intake_service = CanonicalProposalIntakeService(
            action_store=action_store,
            transition_service=transition_service,
            descriptor_store=descriptor_store,
            artifact_registry=artifact_registry,
            contract_registry=connector_contract_registry,
            intake_store=proposal_intake_store,
            evidence_source_resolver=trusted_evidence_source_resolver,
            evidence_requirement_resolver=evidence_requirement_resolver,
            assurance_profile_store=consequence_assurance_profile_store,
            assurance_profile_resolver=(
                selected_overrides.consequence_assurance_profile_resolver
                if consequence_assurance_profile_store is not None
                else None
            ),
            proposal_guard_claim_store=consequence_passport_claim_store,
            proposal_guard_decision_factory=(
                selected_overrides.proposal_guard_decision_factory
                if consequence_assurance_profile_store is not None
                else None
            ),
        )
        proof_hold_store = (
            persistence_bundle.proof_hold_store
            if persistence_bundle is not None
            else SQLiteProofHoldStore(settings.action_db_path)
        )
        command_journal = (
            persistence_bundle.command_journal
            if persistence_bundle is not None
            else SQLiteActionCommandJournal(settings.action_db_path)
        )
        command_work_queue = (
            persistence_bundle.command_work_queue
            if persistence_bundle is not None
            else SQLiteActionCommandWorkQueue(settings.action_db_path)
        )
        event_inbox = (
            persistence_bundle.event_inbox
            if persistence_bundle is not None
            else None
        )
        readback_transition_service = CanonicalActionReadbackTransitionService(
            store=action_store,
            artifact_resolver=artifact_resolver,
        )
        delayed_consequence_service = CanonicalActionDelayedConsequenceService(
            store=action_store,
            transition_service=transition_service,
            artifact_resolver=artifact_resolver,
        )
        source_reader_registry = (
            selected_overrides.source_reader_registry or TrustedSourceReaderRegistry()
        )
        recovery_case_store = (
            persistence_bundle.recovery_case_store
            if persistence_bundle is not None
            else SQLiteRecoveryCaseStore(settings.action_db_path)
        )
        closure_evidence_store = (
            persistence_bundle.closure_evidence_store
            if persistence_bundle is not None
            else SQLiteClosureEvidenceStore(settings.action_db_path)
        )
        compensation_program_registry = (
            selected_overrides.compensation_program_registry
            or CompensationProgramRegistry()
        )
        readback_owner = ReadbackCommandOwner(
            command_work_queue,
            kernel=CanonicalReadbackRetryKernel(
                action_store=action_store,
                readback_service=readback_transition_service,
                source_readers=source_reader_registry,
                recovery_cases=recovery_case_store,
                closure_evidence=closure_evidence_store,
                reconciliation_gate=consequence_passport_reconciliation_gate,
            ),
        )
        settlement_kernel = CanonicalSettlementWatcherKernel(
            action_store=action_store,
            delayed_service=delayed_consequence_service,
            source_readers=source_reader_registry,
            recovery_cases=recovery_case_store,
            closure_evidence=closure_evidence_store,
            clock=selected_overrides.clock or _utc_now,
            reconciliation_gate=consequence_passport_reconciliation_gate,
        )
        compensation_kernel = CanonicalCompensationStartKernel(
            action_store=action_store,
            delayed_service=delayed_consequence_service,
            programs=compensation_program_registry,
            recovery_cases=recovery_case_store,
            proposal_intake_service=proposal_intake_service,
            source_readers=source_reader_registry,
            closure_evidence=closure_evidence_store,
            clock=selected_overrides.clock or _utc_now,
        )
        compensation_owner = CompensationCommandOwner(
            command_work_queue,
            kernel=compensation_kernel,
        )
        closure_worker_runtime = CanonicalLocalClosureWorkerRuntime(
            action_store=action_store,
            work_queue=command_work_queue,
            readback_kernel=getattr(readback_owner, "_kernel"),
            settlement_kernel=settlement_kernel,
            compensation_kernel=compensation_kernel,
            clock=selected_overrides.clock or _utc_now,
        )
        connector_connection_store = (
            persistence_bundle.connector_connection_store
            if persistence_bundle is not None
            else SQLiteConnectionBindingStore(settings.action_db_path)
        )
        action_reservation_service = CanonicalConsequenceReservationService(
            store=action_store,
            artifact_resolver=artifact_resolver,
            authorization_liveness_validator=(
                action_authority_service
                if isinstance(action_authority_service, ProofCarryingActionAuthorityService)
                else None
            ),
            external_authority_domain_resolver=connector_connection_store,
        )
        action_execution_service = CanonicalActionExecutionMembrane(
            store=action_store,
            artifact_resolver=artifact_resolver,
        )
        governed_connector_adapter_registry = (
            GovernedConnectorAdapterRegistry()
        )
        governed_connector_executor_registry = GovernedConnectorExecutorRegistry()
        connector_secret_providers = dict(
            selected_overrides.connector_secret_providers or {}
        )
        if settings.auth_mode in {"local_token", "test"}:
            connector_secret_providers.setdefault(
                "developer_encrypted",
                EncryptedDeveloperSecretProvider(
                    settings.state_root / "connector_secrets"
                ),
            )
        connector_credential_broker = ConnectorCredentialBroker(
            binding_store=connector_connection_store,
            secret_providers=connector_secret_providers,
        )
        action_pack_connection_activation_service = (
            ActionPackConnectionActivationService(
                connection_binding_store=connector_connection_store,
                secret_providers=connector_secret_providers,
            )
        )
        dispatch_signing_key = (
            os.environ.get("YUVIN_DISPATCH_CAPABILITY_SIGNING_KEY") or ""
        ).encode("utf-8")
        dispatch_signing_key_id = str(
            os.environ.get("YUVIN_DISPATCH_CAPABILITY_KEY_ID") or ""
        ).strip()
        if settings.auth_mode in {"local_token", "test"}:
            dispatch_signing_key = hashlib.sha256(
                (
                    "yuvin-loopback-local-dispatch:"
                    + _local_runtime_trust_seed(settings)
                ).encode("utf-8")
            ).digest()
            dispatch_signing_key_id = (
                dispatch_signing_key_id
                or "yuvin-loopback-local-dispatch-key"
            )
            dispatch_enforcement_mode = "fenced_v2_local_evaluation"
        elif len(dispatch_signing_key) >= 32 and dispatch_signing_key_id:
            dispatch_enforcement_mode = "fenced_v2"
        else:
            dispatch_enforcement_mode = (
                "blocked_missing_deployment_dispatch_key"
            )
        dispatch_capability_authority = (
            DispatchCapabilityAuthority(
                signing_key=dispatch_signing_key,
                issuer_key_id=dispatch_signing_key_id,
            )
            if len(dispatch_signing_key) >= 24
            and dispatch_signing_key_id
            else None
        )
        dispatch_replay_store = (
            persistence_bundle.dispatch_replay_store
            if persistence_bundle is not None
            else SQLiteDispatchReplayStore(settings.action_db_path)
        )
        qualification_root_refs_configured = any(
            (
                settings.qualification_signer_root_refs,
                settings.qualification_executor_root_refs,
                settings.qualification_validator_root_refs,
            )
        )
        qualification_issuer_keys: dict[str, bytes] = {}
        qualification_executor_keys: dict[str, bytes] = {}
        qualification_validator_keys: dict[str, bytes] = {}
        qualification_root_resolution_ok = False
        if qualification_root_refs_configured:
            try:
                qualification_issuer_keys = (
                    _resolve_qualification_root_map(
                        settings.qualification_signer_root_refs,
                        injected_resolver=(
                            selected_overrides.qualification_secret_resolver
                        ),
                    )
                )
                qualification_executor_keys = (
                    _resolve_qualification_root_map(
                        settings.qualification_executor_root_refs,
                        injected_resolver=(
                            selected_overrides.qualification_secret_resolver
                        ),
                    )
                )
                qualification_validator_keys = (
                    _resolve_qualification_root_map(
                        settings.qualification_validator_root_refs,
                        injected_resolver=(
                            selected_overrides.qualification_secret_resolver
                        ),
                    )
                )
                all_root_ids = (
                    set(qualification_issuer_keys)
                    | set(qualification_executor_keys)
                    | set(qualification_validator_keys)
                )
                all_root_material = tuple(
                    qualification_issuer_keys.values()
                ) + tuple(qualification_executor_keys.values()) + tuple(
                    qualification_validator_keys.values()
                )
                configured_root_count = sum(
                    len(roots)
                    for roots in (
                        qualification_issuer_keys,
                        qualification_executor_keys,
                        qualification_validator_keys,
                    )
                )
                qualification_root_resolution_ok = bool(
                    qualification_issuer_keys
                    and qualification_executor_keys
                    and qualification_validator_keys
                    and len(all_root_ids) == configured_root_count
                    and len(
                        {
                            hashlib.sha256(material).digest()
                            for material in all_root_material
                        }
                    )
                    == configured_root_count
                )
            except (TypeError, ValueError):
                qualification_root_resolution_ok = False
            if not qualification_root_resolution_ok:
                # Never retain a partially trusted role set.
                qualification_issuer_keys = {}
                qualification_executor_keys = {}
                qualification_validator_keys = {}
        elif settings.auth_mode in {"local_token", "test"}:
            local_seed = _local_runtime_trust_seed(settings)
            qualification_issuer_keys = {
                "yuvin-loopback-local-qualification-signer": hashlib.sha256(
                    ("qualification-signer:" + local_seed).encode("utf-8")
                ).digest()
            }
            qualification_executor_keys = {
                "yuvin-loopback-local-qualification-executor": hashlib.sha256(
                    ("qualification-executor:" + local_seed).encode("utf-8")
                ).digest()
            }
            qualification_validator_keys = {
                "yuvin-loopback-local-qualification-validator": hashlib.sha256(
                    ("qualification-validator:" + local_seed).encode("utf-8")
                ).digest()
            }
            qualification_root_resolution_ok = True

        evidence_tenant_id = settings.qualification_evidence_tenant_id
        evidence_action_id = settings.qualification_evidence_action_id
        if (
            not qualification_root_refs_configured
            and settings.auth_mode in {"local_token", "test"}
        ):
            evidence_tenant_id = (
                evidence_tenant_id or "yuvin-local-qualification"
            )
            evidence_action_id = (
                evidence_action_id or "connector-qualification-authority"
            )
        connector_qualification_evidence_resolver = (
            DurableActionArtifactQualificationEvidenceResolver(
                artifact_registry,
                tenant_id=evidence_tenant_id,
                qualification_action_id=evidence_action_id,
            )
            if evidence_tenant_id and evidence_action_id
            else None
        )
        deployment_qualification_activation_context_resolver = (
            _DeploymentQualificationActivationContextResolver(
                environment_id=settings.qualification_environment_id,
                tested_source_commit=(
                    settings.qualification_tested_source_commit
                ),
                tested_package_hash=(
                    settings.qualification_tested_package_hash
                ),
                connection_binding_store=connector_connection_store,
                clock=selected_overrides.clock or _utc_now,
            )
            if settings.qualification_tested_source_commit
            and settings.qualification_tested_package_hash
            else None
        )
        qualification_activation_contexts: dict[
            str,
            ConnectorQualificationActivationContextV1,
        ] = {}

        def _published_or_deployment_activation_context(
            record: ConnectorActionQualificationV1,
        ) -> ConnectorQualificationActivationContextV1:
            published = qualification_activation_contexts.get(
                record.qualification_hash
            )
            if published is not None:
                return published
            if deployment_qualification_activation_context_resolver is not None:
                return deployment_qualification_activation_context_resolver(record)
            if settings.auth_mode in {"local_token", "test"}:
                return ConnectorQualificationActivationContextV1(
                    tested_source_commit=record.tested_source_commit,
                    tested_package_hash=record.tested_package_hash,
                    connection_binding_hash=record.connection_binding_hash,
                    provider_account_scope_hash=record.provider_account_scope_hash,
                    credential_scope_hash=record.credential_scope_hash,
                )
            raise ValueError(
                "connector_qualification.activation_context_missing"
            )

        connector_qualification_activation_context_resolver = (
            _published_or_deployment_activation_context
            if deployment_qualification_activation_context_resolver is not None
            or settings.auth_mode in {"local_token", "test"}
            else None
        )
        qualification_deployment_context_ready = bool(
            connector_qualification_evidence_resolver is not None
            and deployment_qualification_activation_context_resolver
            is not None
        )
        if (
            qualification_root_refs_configured
            and qualification_root_resolution_ok
            and qualification_deployment_context_ready
        ):
            connector_qualification_enforcement_mode = (
                "named_scope_test_deployment"
                if settings.auth_mode == "test"
                else "named_scope_local_deployment"
                if settings.auth_mode == "local_token"
                else "named_scope_production"
            )
        elif (
            not qualification_root_refs_configured
            and settings.auth_mode in {"local_token", "test"}
        ):
            connector_qualification_enforcement_mode = (
                "named_scope_local_evaluation"
            )
        else:
            connector_qualification_enforcement_mode = (
                "blocked_missing_qualification_trust_root"
            )
        connector_action_qualification_registry = (
            persistence_bundle.build_connector_qualification_registry(
                trusted_issuer_keys=qualification_issuer_keys,
                trusted_executor_keys=qualification_executor_keys,
                trusted_validator_keys=qualification_validator_keys,
                evidence_resolver=(
                    connector_qualification_evidence_resolver
                ),
                activation_context_resolver=(
                    connector_qualification_activation_context_resolver
                ),
            )
            if persistence_bundle is not None
            else SQLiteConnectorActionQualificationRegistry(
                settings.action_db_path,
                trusted_issuer_keys=qualification_issuer_keys,
                trusted_executor_keys=qualification_executor_keys,
                trusted_validator_keys=qualification_validator_keys,
                evidence_resolver=(
                    connector_qualification_evidence_resolver
                ),
                activation_context_resolver=(
                    connector_qualification_activation_context_resolver
                ),
            )
        )
        if qualification_environment == "development":
            required_connector_qualification_tier = "development"
            require_connector_qualification_for_authority = False
        elif qualification_environment == "production":
            required_connector_qualification_tier = (
                "production_certified_for_named_scope"
            )
            require_connector_qualification_for_authority = True
        else:
            required_connector_qualification_tier = "external_sandbox"
            require_connector_qualification_for_authority = True
        governance_context_compiler.set_connector_qualification_authority(
            connection_binding_store=connector_connection_store,
            qualification_registry=(
                connector_action_qualification_registry
            ),
            required_tier=required_connector_qualification_tier,
            required=require_connector_qualification_for_authority,
        )
        proposal_intake_service.set_connector_qualification_preflight(
            governance_context_compiler.preflight_connector_qualification,
            required=require_connector_qualification_for_authority,
        )
        dispatch_state_validator = SQLiteCanonicalDispatchStateValidator(
            action_store=action_store,
            authority_store=action_authority_store,
            connection_binding_store=connector_connection_store,
            qualification_registry=connector_action_qualification_registry,
            require_qualification=True,
        )
        action_query_service = ActionQueryService(
            store=action_store,
            descriptor_store=descriptor_store,
            proof_hold_store=proof_hold_store,
            reader_policy=_reader_policy(settings),
        )
        action_command_service = ActionCommandService(
            transition_service=transition_service,
            descriptor_store=descriptor_store,
            proof_hold_store=proof_hold_store,
            command_journal=command_journal,
            artifact_resolver=artifact_resolver,
            authority_service=action_authority_service,
            readback_owner=readback_owner,
            compensation_owner=compensation_owner,
            evidence_admission_service=proposal_intake_service,
        )
        canonical_action_runtime_registry = CanonicalActionRuntimeRegistry()
        canonical_action_flow_service = CanonicalActionFlowService(
            proposal_intake_service=proposal_intake_service,
            transition_service=transition_service,
            action_store=action_store,
            artifact_registry=artifact_registry,
            descriptor_store=descriptor_store,
            contract_registry=connector_contract_registry,
            reservation_service=action_reservation_service,
            execution_service=action_execution_service,
            source_readers=source_reader_registry,
            closure_worker_runtime=closure_worker_runtime,
            work_queue=command_work_queue,
            runtime_registry=canonical_action_runtime_registry,
            executor_registry=governed_connector_executor_registry,
            action_authority_store=action_authority_store,
            intelligence_bridge=proof_carrying_memory_bridge,
        )
        action_command_service.set_post_command_hook(
            canonical_action_flow_service.after_action_command
        )
        action_pack_runtime_factory_registry = (
            InMemoryActionPackRuntimeFactoryRegistry()
        )
        action_pack_runtime_factory_registry.register(
            github_close_issue_runtime_factory()
        )
        action_pack_runtime_factory_registry.register(
            github_create_issue_runtime_factory()
        )
        action_pack_runtime_factory_registry.register(
            stripe_refund_runtime_factory()
        )
        action_pack_runtime_assembler = ActionPackRuntimeAssembler(
            bundle_registry=connector_bundle_registry,
            connection_binding_store=connector_connection_store,
            qualification_registry=connector_action_qualification_registry,
            factory_registry=action_pack_runtime_factory_registry,
            runtime_registry=canonical_action_runtime_registry,
            credential_broker=connector_credential_broker,
            service_graph={
                "source_reader_registry": source_reader_registry,
                "compensation_program_registry": (
                    compensation_program_registry
                ),
                "governed_connector_executor_registry": (
                    governed_connector_executor_registry
                ),
                "descriptor_store": descriptor_store,
                "action_execution_service": action_execution_service,
                "action_flow_service": canonical_action_flow_service,
            },
            minimum_qualification_tier=required_connector_qualification_tier,
            now=selected_overrides.clock or _utc_now,
        )
        action_pack_qualification_runner = None
        if (
            connector_qualification_evidence_resolver is not None
            and qualification_issuer_keys
            and qualification_executor_keys
            and qualification_validator_keys
        ):
            issuer_key_id, issuer_key = next(
                iter(sorted(qualification_issuer_keys.items()))
            )
            executor_key_id, executor_key = next(
                iter(sorted(qualification_executor_keys.items()))
            )
            validator_key_id, validator_key = next(
                iter(sorted(qualification_validator_keys.items()))
            )
            selected_qualification_runner = ActionPackQualificationRunner(
                bundle_registry=connector_bundle_registry,
                connection_binding_store=connector_connection_store,
                qualification_registry=connector_action_qualification_registry,
                evidence_resolver=connector_qualification_evidence_resolver,
                activation_context_publisher=(
                    lambda record, context: qualification_activation_contexts.__setitem__(
                        record.qualification_hash,
                        context,
                    )
                ),
                issuer_key_id=issuer_key_id,
                issuer_signing_key=issuer_key,
                executor_identity_id=(
                    f"{settings.tenant_id}:connector-qualification-executor"
                ),
                executor_key_id=executor_key_id,
                executor_signing_key=executor_key,
                validator_identity_id=(
                    f"{settings.tenant_id}:connector-qualification-validator"
                ),
                validator_key_id=validator_key_id,
                validator_signing_key=validator_key,
                qualification_signer_identity_id=(
                    f"{settings.tenant_id}:connector-qualification-signer"
                ),
                governance_binding_store=governance_action_binding_store,
                clock=selected_overrides.clock or _utc_now,
            )

            def _reconcile_selected_action_runtime(
                *,
                tenant_id: str,
                environment_id: str,
                connector_id: str,
                action_type: str,
            ) -> ActionPackRuntimeAssemblyReportV1:
                return action_pack_runtime_assembler.reconcile(
                    tenant_id=tenant_id,
                    environment_id=environment_id,
                )

            action_pack_qualification_runner = ActionPackQualificationApiRunner(
                qualification_runner=selected_qualification_runner,
                runtime_reconciler=_reconcile_selected_action_runtime,
            )
        try:
            action_pack_runtime_readiness = (
                action_pack_runtime_assembler.reconcile(
                    tenant_id=settings.tenant_id,
                    environment_id=settings.qualification_environment_id,
                )
            )
        except Exception:
            action_pack_runtime_readiness = ActionPackRuntimeAssemblyReportV1(
                tenant_id=settings.tenant_id,
                environment_id=settings.qualification_environment_id,
                readiness=(),
            )
        constitution_key_text = str(
            os.environ.get("YUVIN_GOVERNANCE_CONSTITUTION_SIGNING_KEY") or ""
        )
        constitution_key_id = str(
            os.environ.get("YUVIN_GOVERNANCE_CONSTITUTION_KEY_ID") or ""
        ).strip()
        if not constitution_key_text and settings.auth_mode in {"local_token", "test"}:
            constitution_key_text = hashlib.sha256(
                (
                    "yuvin-loopback-local-constitution:"
                    + _local_runtime_trust_seed(settings)
                ).encode("utf-8")
            ).hexdigest()
            constitution_key_id = (
                constitution_key_id
                or "yuvin-loopback-local-constitution-key"
            )
        if len(constitution_key_text.encode("utf-8")) < 32 or not constitution_key_id:
            raise RuntimeError(
                "deployment-backed tenant governance constitution key and key ID are required"
            )
        trusted_constitution_keys = {
            constitution_key_id: constitution_key_text.encode("utf-8")
        }
        tenant_governance_constitution_store = (
            persistence_bundle.build_constitution_store(
                trusted_deployment_keys=trusted_constitution_keys,
            )
            if persistence_bundle is not None
            else SQLiteTenantGovernanceConstitutionStore(
                settings.action_db_path,
                trusted_deployment_keys=trusted_constitution_keys,
            )
        )
        governed_configuration_command_store = (
            persistence_bundle.governed_configuration_command_store
            if persistence_bundle is not None
            else SQLiteGovernedConfigurationCommandStore(
                settings.action_db_path
            )
        )
        governed_configuration_mutation_service = (
            GovernedConfigurationMutationService(
                constitution_store=tenant_governance_constitution_store,
                command_store=governed_configuration_command_store,
                product_control_plane=product_control_plane,
                product_trust_registry=product_trust_registry,
                transition_service=transition_service,
                descriptor_store=descriptor_store,
                authority_store=action_authority_store,
                authority_closure=action_authority_closure_service,
                governance_binding_store=governance_action_binding_store,
                reservation_service=action_reservation_service,
                execution_service=action_execution_service,
                readback_service=readback_transition_service,
                connector_connection_store=connector_connection_store,
                connection_activation_service=(
                    action_pack_connection_activation_service
                ),
                clock=selected_overrides.clock or _utc_now,
            )
        )
        governance_context_compiler.set_configuration_reconciliation_guard(
            governed_configuration_mutation_service.configuration_registry.reconcile
        )
        productization_registry = SQLiteProductizationRegistry(settings.action_db_path)
        productization_service = YuvinProductizationService(productization_registry)
        consequence_passport_service: ConsequencePassportOperatorService | None = None
        consequence_passport_issuance_worker: SQLiteConsequencePassportIssuanceWorkerV2 | None = None
        consequence_passport_trust_bundle_path: Path | None = None
        if settings.storage_backend == "sqlite":
            passport_envelope_verifier = None
            passport_trusted_issuer = None
            if selected_overrides.enable_development_passport_worker:
                if (
                    settings.qualification_environment_id != "development"
                    or settings.auth_mode not in {"local_token", "test"}
                ):
                    raise ValueError(
                        "passport.development_worker_requires_local_development"
                    )
                transient_failures = int(
                    selected_overrides.development_passport_signer_transient_failures
                )
                if transient_failures < 0:
                    raise ValueError("passport.development_signer_failures_invalid")
                signer, trust_bundle, consequence_passport_trust_bundle_path = (
                    _development_passport_signing_material(settings.state_root)
                )

                def passport_envelope_verifier(envelope: Any) -> bool:
                    return verify_consequence_passport_envelope_v2(
                        envelope,
                        pinned_trust_bundle=trust_bundle,
                    ).valid

                passport_trusted_issuer = _DevelopmentPassportFrozenPayloadIssuer(
                    signer=signer,
                    trust_bundle=trust_bundle,
                    transient_failures=transient_failures,
                    crash_after_signing=(
                        selected_overrides.development_passport_crash_after_signing
                    ),
                )
            passport_ledger = SQLiteConsequencePassportIssuanceLedger(
                settings.action_db_path,
                envelope_verifier=passport_envelope_verifier,
            )
            passport_issuance_service = SQLiteConsequencePassportIssuanceServiceV2(
                snapshot_reader=SQLiteCanonicalConsequenceSnapshotReader(settings.action_db_path),
                issuance_ledger=passport_ledger,
                issuer_configuration=ConsequencePassportIssuerConfigurationV1(
                    namespace="yuvin",
                    deployment_hash=settings.settings_hash(),
                    environment=settings.qualification_environment_id,
                    assurance_level="development",
                    product_version="v0_1_0",
                    redaction_profile_id="passport-v2-secret-free",
                    redaction_profile_hash=sha256_payload({"profile": "passport-v2-secret-free"}),
                    allowlisted_fields_hash=sha256_payload({"fields": "passport-v2-secret-free"}),
                ),
            )
            consequence_passport_service = ConsequencePassportOperatorService(
                issuance_service=passport_issuance_service,
                issuance_ledger=passport_ledger,
                command_journal=command_journal,
                assurance_level="development",
            )
            if passport_trusted_issuer is not None and passport_envelope_verifier is not None:
                consequence_passport_issuance_worker = (
                    SQLiteConsequencePassportIssuanceWorkerV2(
                        issuance_ledger=passport_ledger,
                        worker_id="yuvin-service-container-development-passport-worker",
                        trusted_issuer=passport_trusted_issuer,
                        pinned_trust_verifier=passport_envelope_verifier,
                        lease_seconds=30,
                        retry_after_seconds=5,
                    )
                )
        stripe_webhook_ingress = SQLiteStripeWebhookIngressV2(
            settings.action_db_path
        )
        stripe_webhook_binding_provider = (
            selected_overrides.stripe_webhook_binding_provider
        )
        try:
            product_control_command_descriptor_issuer = (
                ProductControlCommandDescriptorIssuer(
                    allow_local_fallback=settings.auth_mode in {"local_token", "test"},
                )
            )
        except ProductControlCommandDescriptorError as exc:
            if exc.code != "product_control_descriptor_trust_root_missing":
                raise
            product_control_command_descriptor_issuer = None
        product_control_plane.bind_operator_dependencies(
            YuvinProductControlDependencies(
                productization_service=productization_service,
                connector_bundle_registry=connector_bundle_registry,
                connector_action_qualification_registry=(
                    connector_action_qualification_registry
                ),
                action_pack_qualification_runner=action_pack_qualification_runner,
                governed_configuration_mutation_service=(
                    governed_configuration_mutation_service
                ),
                product_trust_service=product_trust_service,
                tenant_governance_constitution_store=(
                    tenant_governance_constitution_store
                ),
                command_descriptor_issuer=product_control_command_descriptor_issuer,
                stripe_webhook_ingress=stripe_webhook_ingress,
                stripe_webhook_binding_provider=stripe_webhook_binding_provider,
            )
        )
        return cls(
            settings=settings,
            governance_profile_id="governance",
            persistence_bundle=persistence_bundle,
            action_store=action_store,
            artifact_registry=artifact_registry,
            artifact_resolver=artifact_resolver,
            action_authority_store=action_authority_store,
            action_authority_closure_service=action_authority_closure_service,
            governance_action_binding_store=governance_action_binding_store,
            governance_context_compiler=governance_context_compiler,
            action_authority_service=action_authority_service,
            authority_enforcement_mode=authority_enforcement_mode,
            transition_service=transition_service,
            descriptor_store=descriptor_store,
            connector_contract_registry=connector_contract_registry,
            proposal_intake_store=proposal_intake_store,
            trusted_evidence_source_resolver=trusted_evidence_source_resolver,
            consequence_assurance_profile_store=consequence_assurance_profile_store,
            consequence_passport_claim_store=consequence_passport_claim_store,
            consequence_passport_reconciliation_gate=consequence_passport_reconciliation_gate,
            proposal_intake_service=proposal_intake_service,
            proof_hold_store=proof_hold_store,
            command_journal=command_journal,
            command_work_queue=command_work_queue,
            event_inbox=event_inbox,
            process_lease_store=(
                persistence_bundle.process_lease_store
                if persistence_bundle is not None
                else None
            ),
            internal_outbox_consumer=(
                persistence_bundle.internal_outbox_consumer
                if persistence_bundle is not None
                else None
            ),
            dead_letter_intervention_store=(
                persistence_bundle.dead_letter_intervention_store
                if persistence_bundle is not None
                else None
            ),
            readback_transition_service=readback_transition_service,
            delayed_consequence_service=delayed_consequence_service,
            source_reader_registry=source_reader_registry,
            recovery_case_store=recovery_case_store,
            closure_evidence_store=closure_evidence_store,
            compensation_program_registry=compensation_program_registry,
            settlement_kernel=settlement_kernel,
            closure_worker_runtime=closure_worker_runtime,
            readback_owner=readback_owner,
            compensation_owner=compensation_owner,
            action_reservation_service=action_reservation_service,
            action_execution_service=action_execution_service,
            governed_connector_adapter_registry=(
                governed_connector_adapter_registry
            ),
            governed_connector_executor_registry=governed_connector_executor_registry,
            connector_connection_store=connector_connection_store,
            connector_credential_broker=connector_credential_broker,
            action_pack_connection_activation_service=(
                action_pack_connection_activation_service
            ),
            dispatch_capability_authority=dispatch_capability_authority,
            dispatch_replay_store=dispatch_replay_store,
            dispatch_state_validator=dispatch_state_validator,
            dispatch_enforcement_mode=dispatch_enforcement_mode,
            connector_action_qualification_registry=(
                connector_action_qualification_registry
            ),
            connector_qualification_evidence_resolver=(
                connector_qualification_evidence_resolver
            ),
            connector_qualification_activation_context_resolver=(
                connector_qualification_activation_context_resolver
            ),
            connector_qualification_root_roles_separated=(
                qualification_root_resolution_ok
            ),
            connector_qualification_enforcement_mode=(
                connector_qualification_enforcement_mode
            ),
            action_query_service=action_query_service,
            action_command_service=action_command_service,
            canonical_action_runtime_registry=canonical_action_runtime_registry,
            canonical_action_flow_service=canonical_action_flow_service,
            action_pack_runtime_factory_registry=(
                action_pack_runtime_factory_registry
            ),
            action_pack_runtime_assembler=action_pack_runtime_assembler,
            action_pack_runtime_readiness=action_pack_runtime_readiness,
            action_pack_qualification_runner=action_pack_qualification_runner,
            proof_carrying_memory_bridge=proof_carrying_memory_bridge,
            connector_bundle_registry=connector_bundle_registry,
            product_control_store=product_control_store,
            product_control_plane=product_control_plane,
            tenant_governance_constitution_store=tenant_governance_constitution_store,
            governed_configuration_command_store=governed_configuration_command_store,
            governed_configuration_mutation_service=governed_configuration_mutation_service,
            product_trust_registry=product_trust_registry,
            product_trust_service=product_trust_service,
            productization_registry=productization_registry,
            productization_service=productization_service,
            consequence_passport_service=consequence_passport_service,
            consequence_passport_issuance_worker=consequence_passport_issuance_worker,
            consequence_passport_trust_bundle_path=consequence_passport_trust_bundle_path,
            stripe_webhook_ingress=stripe_webhook_ingress,
            stripe_webhook_binding_provider=stripe_webhook_binding_provider,
            action_writer_policy=settings.action_writer_policy,
            principal_provider=principal_provider,
            lifecycle=ServiceLifecycle(
                settings=settings,
                shutdown_callbacks=(
                    (persistence_bundle.close,)
                    if persistence_bundle is not None
                    else ()
                ),
            ),
        )

    @property
    def action_services(self) -> YuvinActionServices:
        return YuvinActionServices(
            query=self.action_query_service,
            command=self.action_command_service,
            reader_policy=_reader_policy(self.settings),
            descriptor_store=self.descriptor_store,
            proof_hold_store=self.proof_hold_store,
            action_store=self.action_store,
            authority_store=self.action_authority_store,
            closure_evidence_store=self.closure_evidence_store,
            recovery_case_store=self.recovery_case_store,
            command_descriptor_issuer=ConsoleCommandDescriptorIssuer(
                allow_local_fallback=self.settings.auth_mode in {"local_token", "test"},
            ),
            intelligence_bridge=self.proof_carrying_memory_bridge,
        )

    @property
    def operator_services(self) -> YuvinOperatorServices:
        return YuvinOperatorServices(
            action_services=self.action_services,
            proposal_intake_service=self.proposal_intake_service,
            canonical_action_flow_service=self.canonical_action_flow_service,
            product_control_plane=self.product_control_plane,
            consequence_passport_service=self.consequence_passport_service,
            principal_provider=self.principal_provider.resolve_principal,
        )

    def canonical_execution_context(
        self,
        *,
        tenant_id: str = "workspace",
        supervisor_bridge: Any = None,
    ) -> CanonicalExecutionContext:
        return CanonicalExecutionContext(
            tenant_id=str(tenant_id or "workspace"),
            action_state_store=self.action_store,
            transition_service=self.transition_service,
            reservation_service=self.action_reservation_service,
            execution_service=self.action_execution_service,
            readback_owner=self.readback_owner,
            compensation_owner=self.compensation_owner,
            writer_policy=self.action_writer_policy.writer_policy_for_commit(commit_requested=True),
            service_ownership_hash=self.ownership_report().get("service_ownership_hash", ""),
            owner_id="yuvin.service_container.canonical_consequence_gateway",
            direct_executor_allowed=False,
            dispatch_executor_guard=self.governed_connector_executor_registry,
            supervisor_bridge=supervisor_bridge,
        )

    def register_governed_connector_executor(self, executor: Any) -> Any:
        """Admit one exact connector bridge into this app's service graph."""

        return self.governed_connector_executor_registry.register(executor)

    def run_consequence_passport_issuance_once(
        self,
        *,
        tenant_id: str,
        now: str | None = None,
    ) -> Any:
        """Run the opt-in leased development worker owned by this container."""

        worker = self.consequence_passport_issuance_worker
        if worker is None:
            raise RuntimeError("passport.development_worker_unavailable")
        return worker.run_once(tenant_id=tenant_id, now=now)

    def register_canonical_action_runtime_binding(
        self,
        binding: CanonicalActionRuntimeBinding,
    ) -> CanonicalActionRuntimeBinding:
        """Admit one connector/action into the single product action flow.

        This does not qualify a connector or create an executor bridge.  Those
        controls must already have been completed, and the flow rechecks exact
        executor identity immediately before a consequence is reserved.
        """

        registered = self.canonical_action_runtime_registry.register(binding)
        self.canonical_action_flow_service.recover_open_actions()
        return registered

    def register_governed_connector_adapter(
        self,
        *,
        connector_id: str,
        action_type: str,
        connector_implementation_hash: str,
        adapter: Callable[[Any, Any], Any],
    ) -> Any:
        """Register one exact in-process adapter build in the app graph."""

        return self.governed_connector_adapter_registry.register(
            connector_id=connector_id,
            action_type=action_type,
            connector_implementation_hash=(
                connector_implementation_hash
            ),
            adapter=adapter,
        )

    def build_governed_connector_executor(
        self,
        *,
        compiled: Any,
        action_type: str,
        binding: Any,
        adapter: Callable[[Any, Any], Any],
        request: dict[str, Any] | None,
        required_secret_names: tuple[str, ...],
        required_scopes: tuple[str, ...],
        target_resource: str,
        worker_id: str,
        deployment_id: str,
        environment_id: str,
        required_qualification_tier: str,
        use_context_dispatch_request: bool = False,
    ) -> CanonicalWorkerExecutorBridge:
        """Build and register the only production-capable connector executor."""

        if self.dispatch_capability_authority is None:
            raise RuntimeError(
                "deployment-backed dispatch capability key is required"
            )
        contract = compiled.action_contract_map.get(str(action_type))
        if contract is None:
            raise ValueError("connector action contract is not compiled")
        registered_adapter = (
            self.governed_connector_adapter_registry.resolve(
                connector_id=compiled.definition.connector_id,
                action_type=str(action_type),
                connector_implementation_hash=(
                    contract.connector_implementation_hash
                ),
            )
        )
        if registered_adapter is not adapter:
            raise ValueError(
                "connector_worker.connector_adapter_identity_drift"
            )
        qualification = (
            self.connector_action_qualification_registry.resolve_required(
                tenant_id=binding.tenant_id,
                environment_id=environment_id,
                connector_id=compiled.definition.connector_id,
                action_type=action_type,
                connector_release_id=compiled.definition.connector_release_id,
                action_contract_hash=contract.contract_hash,
                implementation_build_hash=(
                    contract.connector_implementation_hash
                ),
                external_authority_domain_id=(
                    binding.external_authority_domain_id
                ),
                connection_binding_hash=binding.binding_hash,
                required_tier=required_qualification_tier,
            )
        )
        profile = qualification.profile
        expected_egress_policy_hash = _sha256_json(compiled.network_policy)
        if profile.egress_policy_hash != expected_egress_policy_hash:
            raise ValueError(
                "qualified egress policy does not match compiled connector"
            )
        expected_broker_policy_hash = _sha256_json(
            {
                "broker_type": type(
                    self.connector_credential_broker
                ).__name__,
                "max_lease_seconds": int(
                    self.connector_credential_broker.max_lease_seconds
                ),
            }
        )
        if (
            profile.credential_broker_policy_hash
            != expected_broker_policy_hash
        ):
            raise ValueError(
                "qualified credential broker policy does not match runtime"
            )
        worker = LocalConnectorWorker(
            worker_id=worker_id,
            deployment_id=deployment_id,
            authority=self.dispatch_capability_authority,
            replay_store=self.dispatch_replay_store,
            adapters={
                (
                    compiled.definition.connector_id,
                    str(action_type),
                ): registered_adapter
            },
            dispatch_state_validator=self.dispatch_state_validator,
            require_v2_grants=True,
        )
        bridge = CanonicalWorkerExecutorBridge(
            compiled=compiled,
            action_type=action_type,
            binding=binding,
            credential_broker=self.connector_credential_broker,
            capability_authority=self.dispatch_capability_authority,
            worker=worker,
            request=request,
            required_secret_names=required_secret_names,
            required_scopes=required_scopes,
            target_resource=target_resource,
            dispatch_state_validator=self.dispatch_state_validator,
            egress_policy_hash=profile.egress_policy_hash,
            credential_broker_policy_hash=(
                profile.credential_broker_policy_hash
            ),
            provider_idempotency_semantics=(
                profile.provider_idempotency_semantics
            ),
            unsafe_retry_class=profile.unsafe_retry_class,
            source_readback_profile_hash=(
                profile.source_readback_profile_hash
            ),
            qualification=qualification,
            use_context_dispatch_request=use_context_dispatch_request,
        )
        return self.register_governed_connector_executor(bridge)

    def build_canonical_action_runtime_binding(
        self,
        *,
        compiled: Any,
        action_type: str,
        binding: Any,
        adapter: Callable[[Any, Any], Any],
        dispatch_request_builder: Callable[[Any], dict[str, Any]],
        evidence_acquirer: Callable[[Any], tuple[str, ...] | list[str]],
        source_reader: Callable[[Any], Any],
        reader_release_id: str,
        required_secret_names: tuple[str, ...],
        required_scopes: tuple[str, ...],
        target_resource: str,
        worker_id: str,
        deployment_id: str,
        environment_id: str,
        required_qualification_tier: str,
        semantic_lock_factory: Callable[[Any], str] | None = None,
    ) -> CanonicalActionRuntimeBinding:
        """Build the only dynamic connector bridge accepted by the action flow.

        The request builder receives the immutable, kernel-derived action
        context.  Its result is hashed before reservation and supplied to the
        registered worker bridge only for that attempt.  It is never taken
        from an MCP/HTTP caller at dispatch time.
        """

        contract = compiled.action_contract_map.get(str(action_type))
        if contract is None:
            raise ValueError("connector action contract is not compiled")
        bridge = self.build_governed_connector_executor(
            compiled=compiled,
            action_type=contract.action_type,
            binding=binding,
            adapter=adapter,
            request=None,
            required_secret_names=required_secret_names,
            required_scopes=required_scopes,
            target_resource=target_resource,
            worker_id=worker_id,
            deployment_id=deployment_id,
            environment_id=environment_id,
            required_qualification_tier=required_qualification_tier,
            use_context_dispatch_request=True,
        )
        return self.register_canonical_action_runtime_binding(
            CanonicalActionRuntimeBinding(
                tenant_id=str(binding.tenant_id),
                connector_id=compiled.definition.connector_id,
                action_type=contract.action_type,
                source_system=compiled.definition.source_system,
                reader_release_id=reader_release_id,
                evidence_acquirer=evidence_acquirer,
                dispatch_request_builder=dispatch_request_builder,
                executor=bridge,
                source_reader=source_reader,
                operation_id=contract.action_type,
                semantic_lock_factory=semantic_lock_factory,
            )
        )

    def refresh_action_pack_runtime_readiness(
        self,
    ) -> ActionPackRuntimeAssemblyReportV1:
        """Refresh derived Action Pack runtime bindings from durable authority.

        Runtime activation is a projection over the active bundle, connection,
        qualification, credential broker, and exact factory.  If projection
        fails, keep the previous fail-closed snapshot.
        """

        try:
            self.action_pack_runtime_readiness = (
                self.action_pack_runtime_assembler.reconcile(
                    tenant_id=self.settings.tenant_id,
                    environment_id=self.settings.qualification_environment_id,
                )
            )
        except Exception:
            pass
        return self.action_pack_runtime_readiness

    def ownership_report(self) -> dict[str, Any]:
        self.refresh_action_pack_runtime_readiness()
        command_transition = getattr(self.action_command_service, "_transition_service", None)
        query_store = getattr(self.action_query_service, "_store", None)
        readback_queue = getattr(self.readback_owner, "_work_queue", None)
        compensation_queue = getattr(self.compensation_owner, "_work_queue", None)
        readback_kernel = getattr(self.readback_owner, "_kernel", None)
        compensation_kernel = getattr(self.compensation_owner, "_kernel", None)
        settlement_kernel = self.settlement_kernel
        reservation_store = getattr(self.action_reservation_service, "_store", None)
        execution_store = getattr(self.action_execution_service, "_store", None)
        store_shared = query_store is self.action_store and getattr(self.transition_service, "_store", None) is self.action_store
        command_shared = command_transition is self.transition_service
        work_queue_shared = readback_queue is self.command_work_queue and compensation_queue is self.command_work_queue
        execution_gateway_shared = reservation_store is self.action_store and execution_store is self.action_store
        writer_policy = self.action_writer_policy
        dynamic_source_reader_count = sum(
            1
            for binding in self.canonical_action_runtime_registry.bindings()
            if callable(getattr(binding, "source_reader", None))
        )
        available_source_reader_count = (
            self.source_reader_registry.registration_count
            + dynamic_source_reader_count
        )
        graph_failures = [
            name
            for name, ok in (
                ("query_transition_store_split", store_shared),
                ("command_transition_service_split", command_shared),
                ("command_work_queue_split", work_queue_shared),
                ("execution_gateway_store_split", execution_gateway_shared),
            )
            if not ok
        ]
        effect_commit_ready = (
            bool(writer_policy.effect_commit_enforced)
            and not graph_failures
            and self.action_store is not None
            and self.transition_service is not None
            and self.action_reservation_service is not None
            and self.action_execution_service is not None
            and self.readback_owner is not None
            and self.action_command_service is not None
            and self.action_query_service is not None
        )
        effect_commit_block_reasons = []
        if not writer_policy.effect_commit_enforced:
            effect_commit_block_reasons.append("canonical_writer_not_enforced")
        effect_commit_block_reasons.extend(graph_failures)
        payload = {
            "schema_version": "yuvin.service_ownership.v1",
            "settings_hash": self.settings.settings_hash(),
            "governance_profile_id": self.governance_profile_id,
            "profile_decision_hash": (
                self.settings.profile_decision.decision_hash if self.settings.profile_decision is not None else ""
            ),
            "profile_selection_source": (
                self.settings.profile_decision.selection_source if self.settings.profile_decision is not None else ""
            ),
            "action_store_object_id": id(self.action_store),
            "transition_service_store_object_id": id(getattr(self.transition_service, "_store", None)),
            "query_store_object_id": id(query_store),
            "command_transition_service_object_id": id(command_transition),
            "transition_service_object_id": id(self.transition_service),
            "command_work_queue_object_id": id(self.command_work_queue),
            "readback_work_queue_object_id": id(readback_queue),
            "compensation_work_queue_object_id": id(compensation_queue),
            "reservation_store_object_id": id(reservation_store),
            "execution_store_object_id": id(execution_store),
            "action_writer_policy": writer_policy.to_diagnostics(),
            "effect_commit_ready": effect_commit_ready,
            "effect_commit_block_reason_codes": effect_commit_block_reasons,
            "query_and_transition_share_store": store_shared,
            "command_uses_transition_service": command_shared,
            "readback_and_compensation_share_work_queue": work_queue_shared,
            "real_readback_closure_owner": isinstance(
                readback_kernel,
                CanonicalReadbackRetryKernel,
            ),
            "real_settlement_closure_owner": isinstance(
                settlement_kernel,
                CanonicalSettlementWatcherKernel,
            ),
            "real_compensation_closure_owner": isinstance(
                compensation_kernel,
                CanonicalCompensationStartKernel,
            ),
            "closure_scheduler_container_owned": isinstance(
                self.closure_worker_runtime,
                CanonicalLocalClosureWorkerRuntime,
            ),
            "closure_evidence_store_container_owned": (
                self.closure_evidence_store is not None
                and (
                    self.persistence_bundle is None
                    or self.closure_evidence_store
                    is self.persistence_bundle.closure_evidence_store
                )
            ),
            "governed_connector_adapter_registry_owned": isinstance(
                self.governed_connector_adapter_registry,
                GovernedConnectorAdapterRegistry,
            ),
            "registered_governed_connector_adapter_count": (
                self.governed_connector_adapter_registry.registration_count
            ),
            "governed_connector_executor_registry_owned": isinstance(
                self.governed_connector_executor_registry,
                GovernedConnectorExecutorRegistry,
            ),
            "registered_governed_connector_executor_count": (
                self.governed_connector_executor_registry.registration_count
            ),
            "action_pack_connection_activation_service_owned": isinstance(
                self.action_pack_connection_activation_service,
                ActionPackConnectionActivationService,
            ),
            "dispatch_enforcement_mode": self.dispatch_enforcement_mode,
            "dispatch_capability_authority_configured": (
                self.dispatch_capability_authority is not None
            ),
            "dispatch_replay_store_shared_with_canonical_backend": (
                (
                    self.persistence_bundle is not None
                    and self.dispatch_replay_store
                    is self.persistence_bundle.dispatch_replay_store
                )
                or (
                    self.persistence_bundle is None
                    and getattr(self.dispatch_replay_store, "path", None)
                    == getattr(self.action_store, "path", None)
                )
            ),
            "dispatch_state_validator_container_owned": (
                getattr(self.dispatch_state_validator, "action_store", None)
                is self.action_store
            ),
            "fenced_dispatch_production_ready": (
                self.dispatch_enforcement_mode == "fenced_v2"
                and self.dispatch_capability_authority is not None
                and getattr(
                    self.dispatch_state_validator, "action_store", None
                )
                is self.action_store
            ),
            "connector_action_qualification_registry_owned": (
                self.connector_action_qualification_registry is not None
                and (
                    self.persistence_bundle is None
                    or getattr(
                        self.connector_action_qualification_registry,
                        "state_store",
                        None,
                    )
                    is self.action_store
                )
            ),
            "connector_action_qualification_count": (
                self.connector_action_qualification_registry.active_count()
            ),
            "connector_qualification_enforcement_mode": (
                self.connector_qualification_enforcement_mode
            ),
            "connector_qualification_durable_evidence_bound": (
                self.connector_qualification_evidence_resolver is not None
                and getattr(
                    self.connector_action_qualification_registry,
                    "evidence_resolver",
                    None,
                )
                is self.connector_qualification_evidence_resolver
            ),
            "connector_qualification_activation_context_bound": (
                self.connector_qualification_activation_context_resolver
                is not None
                and getattr(
                    self.connector_action_qualification_registry,
                    "activation_context_resolver",
                    None,
                )
                is self.connector_qualification_activation_context_resolver
            ),
            "connector_qualification_root_roles_separated": (
                self.connector_qualification_root_roles_separated
            ),
            "trusted_source_reader_count": self.source_reader_registry.registration_count,
            "dynamic_runtime_source_reader_count": dynamic_source_reader_count,
            "available_source_reader_count": available_source_reader_count,
            "compensation_program_count": self.compensation_program_registry.program_count,
            "closure_workers_production_ready": bool(
                isinstance(readback_kernel, CanonicalReadbackRetryKernel)
                and isinstance(settlement_kernel, CanonicalSettlementWatcherKernel)
                and isinstance(compensation_kernel, CanonicalCompensationStartKernel)
                and isinstance(
                    self.closure_worker_runtime,
                    CanonicalLocalClosureWorkerRuntime,
                )
                and self.closure_evidence_store is not None
                and available_source_reader_count > 0
                and self.compensation_program_registry.program_count > 0
            ),
            "recovery_case_store_container_owned": self.recovery_case_store is not None,
            "reservation_and_execution_share_store": execution_gateway_shared,
            "proposal_intake_container_owned": self.proposal_intake_service is not None,
            "proposal_intake_shares_action_store": getattr(self.proposal_intake_service, "_action_store", None) is self.action_store,
            "proposal_intake_contract_count": len(self.connector_contract_registry.snapshots()),
            "canonical_action_flow_container_owned": isinstance(
                self.canonical_action_flow_service,
                CanonicalActionFlowService,
            ),
            "canonical_action_runtime_binding_count": (
                self.canonical_action_runtime_registry.registration_count
            ),
            "canonical_action_runtime_bindings": [
                {
                    "tenant_id": binding.tenant_id,
                    "connector_id": binding.connector_id,
                    "action_type": binding.action_type,
                }
                for binding in self.canonical_action_runtime_registry.bindings()
            ],
            "action_pack_runtime_factory_registry_owned": isinstance(
                self.action_pack_runtime_factory_registry,
                InMemoryActionPackRuntimeFactoryRegistry,
            ),
            "action_pack_runtime_factory_count": len(
                self.action_pack_runtime_factory_registry.factories()
            ),
            "action_pack_runtime_assembler_owned": isinstance(
                self.action_pack_runtime_assembler,
                ActionPackRuntimeAssembler,
            ),
            "action_pack_qualification_runner_owned": (
                self.action_pack_qualification_runner is not None
            ),
            "action_pack_runtime_reconcile_scope": {
                "tenant_id": self.action_pack_runtime_readiness.tenant_id,
                "environment_id": (
                    self.action_pack_runtime_readiness.environment_id
                ),
            },
            "action_pack_runtime_ready_count": (
                self.action_pack_runtime_readiness.ready_count
            ),
            "action_pack_runtime_readiness": [
                item.to_dict()
                for item in self.action_pack_runtime_readiness.readiness
            ],
            "connector_bundle_registry_container_owned": self.connector_bundle_registry is not None,
            "connector_bundle_registry_db_path": "<configured>",
            "product_control_plane_container_owned": self.product_control_plane is not None,
            "product_control_plane_db_path": "<configured>",
            "tenant_governance_constitution_store_owned": (
                self.tenant_governance_constitution_store is not None
            ),
            "governed_configuration_mutation_service_owned": (
                self.governed_configuration_mutation_service is not None
            ),
            "product_trust_service_container_owned": self.product_trust_service is not None,
            "product_trust_registry_db_path": "<configured>",
            "direct_product_trust_activation_allowed": bool(
                self.product_trust_registry.allow_direct_activation
            ),
            "authority_store_container_owned": self.action_authority_store is not None,
            "authority_closure_container_owned": self.action_authority_closure_service is not None,
            "governance_context_compiler_owned": self.governance_context_compiler is not None,
            "active_governance_action_binding_count": self.governance_action_binding_store.active_count(),
            "authority_enforcement_mode": self.authority_enforcement_mode,
            "rich_authority_enforced": self.authority_enforcement_mode
            in {"proof_carrying_v2", "proof_carrying_v2_local_evaluation"},
            "role_only_authority_active": False,
            "production_authority_blocked": self.authority_enforcement_mode
            == "blocked_missing_deployment_authority_key",
            "productization_service_container_owned": self.productization_service is not None,
            "productization_registry_db_path": "<configured>",
            "consequence_passport_service_container_owned": isinstance(
                self.consequence_passport_service,
                ConsequencePassportOperatorService,
            ),
            "consequence_passport_sqlite_domain_shared": (
                getattr(
                    getattr(self.consequence_passport_service, "_issuance_ledger", None),
                    "path",
                    None,
                )
                == getattr(self.action_store, "path", None)
            ),
            "consequence_passport_action_transition_authority": bool(
                getattr(
                    self.consequence_passport_service,
                    "action_transition_authority",
                    False,
                )
            ),
            "consequence_passport_available": self.consequence_passport_service is not None,
            "consequence_passport_worker_container_owned": isinstance(
                self.consequence_passport_issuance_worker,
                SQLiteConsequencePassportIssuanceWorkerV2,
            ),
            "consequence_passport_development_trust_bundle_configured": (
                self.consequence_passport_trust_bundle_path is not None
            ),
            "consequence_passport_unavailable_reason": (
                "" if self.consequence_passport_service is not None
                else "postgresql_parity_unavailable"
            ),
            "duplicate_action_service_graph_count": len(graph_failures),
            "duplicate_action_service_graph_reasons": graph_failures,
            "trusted_principal_provider": self.principal_provider.to_dict(),
            "operator_services_scoped": True,
        }
        payload["service_ownership_hash"] = _sha256_json(
            {
                "schema_version": payload["schema_version"],
                "settings_hash": payload["settings_hash"],
                "governance_profile_id": payload["governance_profile_id"],
                "profile_decision_hash": payload["profile_decision_hash"],
                "action_writer_policy": payload["action_writer_policy"],
                "effect_commit_ready": payload["effect_commit_ready"],
                "effect_commit_block_reason_codes": payload["effect_commit_block_reason_codes"],
                "query_and_transition_share_store": payload["query_and_transition_share_store"],
                "command_uses_transition_service": payload["command_uses_transition_service"],
                "readback_and_compensation_share_work_queue": payload[
                    "readback_and_compensation_share_work_queue"
                ],
                "real_readback_closure_owner": payload["real_readback_closure_owner"],
                "real_settlement_closure_owner": payload[
                    "real_settlement_closure_owner"
                ],
                "real_compensation_closure_owner": payload["real_compensation_closure_owner"],
                "closure_scheduler_container_owned": payload[
                    "closure_scheduler_container_owned"
                ],
                "closure_evidence_store_container_owned": payload[
                    "closure_evidence_store_container_owned"
                ],
                "governed_connector_adapter_registry_owned": payload[
                    "governed_connector_adapter_registry_owned"
                ],
                "registered_governed_connector_adapter_count": payload[
                    "registered_governed_connector_adapter_count"
                ],
                "governed_connector_executor_registry_owned": payload[
                    "governed_connector_executor_registry_owned"
                ],
                "registered_governed_connector_executor_count": payload[
                    "registered_governed_connector_executor_count"
                ],
                "dispatch_enforcement_mode": payload[
                    "dispatch_enforcement_mode"
                ],
                "dispatch_capability_authority_configured": payload[
                    "dispatch_capability_authority_configured"
                ],
                "dispatch_replay_store_shared_with_canonical_backend": payload[
                    "dispatch_replay_store_shared_with_canonical_backend"
                ],
                "dispatch_state_validator_container_owned": payload[
                    "dispatch_state_validator_container_owned"
                ],
                "fenced_dispatch_production_ready": payload[
                    "fenced_dispatch_production_ready"
                ],
                "connector_action_qualification_registry_owned": payload[
                    "connector_action_qualification_registry_owned"
                ],
                "connector_action_qualification_count": payload[
                    "connector_action_qualification_count"
                ],
                "connector_qualification_enforcement_mode": payload[
                    "connector_qualification_enforcement_mode"
                ],
                "connector_qualification_durable_evidence_bound": payload[
                    "connector_qualification_durable_evidence_bound"
                ],
                "connector_qualification_activation_context_bound": payload[
                    "connector_qualification_activation_context_bound"
                ],
                "connector_qualification_root_roles_separated": payload[
                    "connector_qualification_root_roles_separated"
                ],
                "trusted_source_reader_count": payload["trusted_source_reader_count"],
                "compensation_program_count": payload["compensation_program_count"],
                "closure_workers_production_ready": payload["closure_workers_production_ready"],
                "recovery_case_store_container_owned": payload[
                    "recovery_case_store_container_owned"
                ],
                "reservation_and_execution_share_store": payload["reservation_and_execution_share_store"],
                "proposal_intake_container_owned": payload["proposal_intake_container_owned"],
                "proposal_intake_shares_action_store": payload["proposal_intake_shares_action_store"],
                "proposal_intake_contract_count": payload["proposal_intake_contract_count"],
                "canonical_action_flow_container_owned": payload[
                    "canonical_action_flow_container_owned"
                ],
                "canonical_action_runtime_binding_count": payload[
                    "canonical_action_runtime_binding_count"
                ],
                "canonical_action_runtime_bindings": payload[
                    "canonical_action_runtime_bindings"
                ],
                "productization_service_container_owned": payload["productization_service_container_owned"],
                "productization_registry_db_path": payload["productization_registry_db_path"],
                "consequence_passport_service_container_owned": payload[
                    "consequence_passport_service_container_owned"
                ],
                "consequence_passport_sqlite_domain_shared": payload[
                    "consequence_passport_sqlite_domain_shared"
                ],
                "consequence_passport_action_transition_authority": payload[
                    "consequence_passport_action_transition_authority"
                ],
                "consequence_passport_available": payload[
                    "consequence_passport_available"
                ],
                "consequence_passport_unavailable_reason": payload[
                    "consequence_passport_unavailable_reason"
                ],
                "product_control_plane_container_owned": payload["product_control_plane_container_owned"],
                "product_control_plane_db_path": payload["product_control_plane_db_path"],
                "tenant_governance_constitution_store_owned": payload[
                    "tenant_governance_constitution_store_owned"
                ],
                "governed_configuration_mutation_service_owned": payload[
                    "governed_configuration_mutation_service_owned"
                ],
                "product_trust_service_container_owned": payload["product_trust_service_container_owned"],
                "product_trust_registry_db_path": payload["product_trust_registry_db_path"],
                "direct_product_trust_activation_allowed": payload[
                    "direct_product_trust_activation_allowed"
                ],
                "authority_store_container_owned": payload["authority_store_container_owned"],
                "authority_closure_container_owned": payload["authority_closure_container_owned"],
                "governance_context_compiler_owned": payload[
                    "governance_context_compiler_owned"
                ],
                "active_governance_action_binding_count": payload[
                    "active_governance_action_binding_count"
                ],
                "authority_enforcement_mode": payload["authority_enforcement_mode"],
                "rich_authority_enforced": payload["rich_authority_enforced"],
                "role_only_authority_active": payload["role_only_authority_active"],
                "production_authority_blocked": payload["production_authority_blocked"],
                "duplicate_action_service_graph_count": payload["duplicate_action_service_graph_count"],
                "duplicate_action_service_graph_reasons": payload["duplicate_action_service_graph_reasons"],
                "trusted_principal_provider": payload["trusted_principal_provider"],
                "operator_services_scoped": payload["operator_services_scoped"],
            }
        )
        return payload


def _reader_policy(settings: YuvinAppSettings):
    from yuvin.kernel.action_reader_policy import ActionReaderPolicy

    return ActionReaderPolicy(settings.reader_mode)


def _project_connector_bundles_from_product_control(
    *,
    product_control_store: Any,
    connector_bundle_registry: SQLiteConnectorBundleRegistry,
    tenant_id: str,
    environment_id: str,
) -> None:
    """Project canonical governed connector-bundle activations into runtime registry.

    The governed product-control store is the activation authority for Action
    Pack install commands.  Runtime assembly and selected-action qualification
    consume ``SQLiteConnectorBundleRegistry``.  This projection keeps those
    read models aligned without allowing the runtime registry to become an
    independent product-control writer.
    """

    records = product_control_store.list_active(
        tenant_id=str(tenant_id or "").strip(),
        environment=str(environment_id or "").strip(),
        record_type="connector_bundle",
    )
    for record in records:
        payload = dict(record.payload)
        active = None
        try:
            active = connector_bundle_registry.get_active(
                tenant_id=record.tenant_id,
                environment_id=record.environment,
                connector_id=record.record_id,
            )
        except KeyError:
            active = None
        if active is not None and active.content_hash == record.content_hash:
            continue
        connector_bundle_registry.activate(
            payload,
            activation_principal_id="kernel:product_control_projection",
            replace_active=True,
        )


def _build_principal_provider(
    settings: YuvinAppSettings,
    override: TrustedPrincipalProvider | None,
) -> TrustedPrincipalProvider:
    if settings.auth_mode == "oidc_jwks":
        if override is not None:
            if not override.ready or override.principal_resolver is None:
                raise RuntimeError("oidc_jwks auth requires a configured JWT/JWKS principal resolver")
            if override.auth_mode != "oidc_jwks":
                raise RuntimeError("injected OIDC/JWKS identity provider auth_mode mismatch")
            return override
        from yuvin.oidc_identity import build_oidc_jwks_principal_provider_from_env

        return build_oidc_jwks_principal_provider_from_env()
    if settings.auth_mode == "trusted_proxy":
        if override is None or not override.ready or override.principal_resolver is None:
            raise RuntimeError("trusted_proxy auth requires an injected production identity provider")
        if override.auth_mode != "trusted_proxy":
            raise RuntimeError("injected production identity provider auth_mode mismatch")
        return override
    if override is not None:
        return override
    return TrustedPrincipalProvider(auth_mode=settings.auth_mode, provider_id="local_token")


def _safe_jsonable_static(value: Any) -> Any:
    try:
        json.dumps(value)
        return value
    except TypeError:
        if hasattr(value, "model_dump"):
            return value.model_dump()
        if hasattr(value, "dict"):
            return value.dict()
        if isinstance(value, dict):
            return {str(key): _safe_jsonable_static(item) for key, item in value.items()}
        if isinstance(value, (list, tuple, set)):
            return [_safe_jsonable_static(item) for item in value]
        return str(value)


def _sha256_json(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


__all__ = [
    "SERVICE_CONTAINER_SCHEMA_VERSION",
    "ServiceLifecycle",
    "TrustedPrincipalProvider",
    "YuvinServiceContainer",
    "YuvinServiceOverrides",
]
