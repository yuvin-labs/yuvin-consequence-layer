"""Canonical governance-of-governance execution.

Configuration candidates are compiled before mutation, represented as
canonical meta-actions, approved through proof-carrying authority, executed by
an internal configuration connector, and completed only after exact registry
readback.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

from yuvin.kernel.action_authority_adapter import (
    ProofCarryingActionAuthorityService,
)
from yuvin.kernel.action_authority_closure import (
    ApprovalRouteStepV2,
    CanonicalAuthorityClosureService,
)
from yuvin.kernel.action_authority_contracts import (
    GovernanceContextSnapshotV2,
    PolicyDecisionReceiptV2,
)
from yuvin.kernel.action_authority_store import SQLiteActionAuthorityStore
from yuvin.kernel.action_artifact_store import SQLiteActionArtifactRegistry
from yuvin.kernel.action_command_contracts import TrustedActionPrincipal
from yuvin.kernel.action_command_journal import SQLiteActionCommandJournal
from yuvin.kernel.action_command_service import ActionCommandService
from yuvin.kernel.action_descriptor_store import SQLiteActionDescriptorStore
from yuvin.kernel.action_execution_attempts import (
    CanonicalActionExecutionMembrane,
    ExecutionAttemptCommand,
)
from yuvin.kernel.action_governance_context import (
    GovernanceActionBindingV1,
    SQLiteGovernanceActionBindingStore,
)
from yuvin.kernel.action_lifecycle import (
    ActionIdentity,
    ActionState,
    ArtifactKind,
    ArtifactRef,
    ComponentPrincipalContext,
    TransitionEvidence,
)
from yuvin.kernel.action_read_models import canonical_payload_hash
from yuvin.kernel.action_query_service import ActionQueryService
from yuvin.kernel.action_proof_holds import SQLiteProofHoldStore
from yuvin.kernel.action_reader_policy import ActionReaderPolicy
from yuvin.kernel.action_readback_transitions import (
    CanonicalActionReadbackTransitionService,
    ReadbackTransitionCommand,
)
from yuvin.kernel.action_reservations import (
    CanonicalConsequenceReservationService,
    ConsequenceReservationCommand,
)
from yuvin.kernel.action_state_store import SQLiteActionStateStore
from yuvin.kernel.action_transition_artifacts import (
    DurableCompositeArtifactResolver,
    SafeSelfResolvingArtifactResolver,
)
from yuvin.kernel.action_transition_service import (
    CanonicalActionTransitionService,
    CreateActionCommand,
    StoredActionRecord,
    TransitionActionCommand,
)
from yuvin.kernel.product_control_plane import (
    CompiledProductRecordV1,
    ProductControlPlaneError,
    SQLiteProductControlPlaneStore,
    YuvinProductControlPlaneService,
    canonical_json,
    sha256_payload,
)
from yuvin.kernel.connector_bundle_registry import ConnectorBundleV1
from yuvin.kernel.action_packs.connection_activation import (
    ActionPackConnectionActivationService,
    compile_connector_connection_candidate_v1,
)
from yuvin.kernel.connector_connections import (
    EncryptedDeveloperSecretProvider,
    SQLiteConnectionBindingStore,
)
from yuvin.kernel.governed_configuration_registry import (
    CANONICAL_TRUST_RECORD_TYPES,
    PostgreSQLGovernedConfigurationRegistryCoordinator,
    SQLiteGovernedConfigurationRegistryCoordinator,
)
from yuvin.kernel.product_trust_contracts import (
    SQLiteProductTrustRegistry,
    compile_approval_route_v1,
    compile_evidence_source_contract_v1,
    compile_identity_provider_contract_v1,
    compile_outcome_verification_contract_v1,
    compile_policy_ir_v1,
)
from yuvin.kernel.readback import (
    ReadbackDecision,
    source_bound_readback_metadata,
)
from yuvin.kernel.stable_identity import stable_id


TENANT_GOVERNANCE_CONSTITUTION_SCHEMA_VERSION = "yuvin.tenant_governance_constitution.v1"
GOVERNED_CONFIGURATION_COMMAND_SCHEMA_VERSION = "yuvin.governed_configuration_command.v1"
CONFIGURATION_CONNECTOR_ID = "yuvin.configuration"
CONFIGURATION_CONNECTOR_RELEASE_ID = "yuvin.configuration.v1"
CONFIGURATION_SOURCE_SYSTEM = "yuvin.product_control_registry"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _required(value: Any, field_name: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"{field_name}_required")
    return text


def _sha256(value: Any, field_name: str) -> str:
    text = _required(value, field_name).lower()
    if not text.startswith("sha256:") or len(text) != 71:
        raise ValueError(f"{field_name}_invalid")
    try:
        int(text[7:], 16)
    except ValueError as exc:
        raise ValueError(f"{field_name}_invalid") from exc
    return text


def _signature(signing_key: bytes, content_hash: str) -> str:
    return "sha256:" + hmac.new(signing_key, content_hash.encode("utf-8"), hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class TenantGovernanceConstitutionV1:
    tenant_id: str
    environment: str
    constitution_id: str
    revision_id: str
    required_roles: tuple[str, ...]
    quorum: int
    self_approval_allowed: bool
    approval_ttl_seconds: int
    deployment_key_id: str
    recovery_share_hashes: tuple[str, ...]
    issued_at: str
    content_hash: str
    signature: str
    schema_version: str = TENANT_GOVERNANCE_CONSTITUTION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != TENANT_GOVERNANCE_CONSTITUTION_SCHEMA_VERSION:
            raise ValueError("constitution_schema_version_mismatch")
        for field_name in (
            "tenant_id",
            "environment",
            "constitution_id",
            "revision_id",
            "deployment_key_id",
            "issued_at",
        ):
            object.__setattr__(self, field_name, _required(getattr(self, field_name), field_name))
        roles = tuple(sorted(set(_required(role, "required_role") for role in self.required_roles or ())))
        if not roles:
            raise ValueError("constitution_required_roles_missing")
        object.__setattr__(self, "required_roles", roles)
        if int(self.quorum) <= 0:
            raise ValueError("constitution_quorum_invalid")
        object.__setattr__(self, "quorum", int(self.quorum))
        if int(self.approval_ttl_seconds) <= 0:
            raise ValueError("constitution_approval_ttl_invalid")
        object.__setattr__(self, "approval_ttl_seconds", int(self.approval_ttl_seconds))
        shares = tuple(sorted(set(_sha256(value, "recovery_share_hash") for value in self.recovery_share_hashes or ())))
        if len(shares) < 2:
            raise ValueError("constitution_recovery_shares_insufficient")
        object.__setattr__(self, "recovery_share_hashes", shares)
        material = {
            key: value
            for key, value in asdict(self).items()
            if key not in {"content_hash", "signature"}
        }
        expected = sha256_payload(material)
        if _sha256(self.content_hash, "constitution_content_hash") != expected:
            raise ValueError("constitution_content_hash_mismatch")
        object.__setattr__(self, "content_hash", expected)
        object.__setattr__(self, "signature", _sha256(self.signature, "constitution_signature"))

    @classmethod
    def issue(cls, *, signing_key: bytes, issued_at: str = "", **payload: Any) -> "TenantGovernanceConstitutionV1":
        if not isinstance(signing_key, bytes) or len(signing_key) < 32:
            raise ValueError("constitution_signing_key_invalid")
        base = {
            **payload,
            "issued_at": issued_at or _iso(_now()),
            "schema_version": TENANT_GOVERNANCE_CONSTITUTION_SCHEMA_VERSION,
        }
        base["required_roles"] = tuple(base.get("required_roles") or ())
        base["recovery_share_hashes"] = tuple(base.get("recovery_share_hashes") or ())
        base["content_hash"] = sha256_payload(base)
        base["signature"] = _signature(signing_key, base["content_hash"])
        return cls(**base)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SQLiteTenantGovernanceConstitutionStore:
    """Deployment-root-verified immutable tenant constitution store."""

    def __init__(self, path: str | Path, *, trusted_deployment_keys: Mapping[str, bytes]) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._trusted_deployment_keys = {
            _required(key_id, "deployment_key_id"): bytes(key)
            for key_id, key in dict(trusted_deployment_keys or {}).items()
        }
        if not self._trusted_deployment_keys or any(len(key) < 32 for key in self._trusted_deployment_keys.values()):
            raise ValueError("trusted_deployment_keys_invalid")
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=30.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 5000")
        try:
            connection.execute("PRAGMA journal_mode = WAL")
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc).lower():
                raise
        try:
            yield connection
        except Exception:
            connection.rollback()
            raise
        else:
            connection.commit()
        finally:
            connection.close()

    def _init_schema(self) -> None:
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS tenant_governance_constitutions_v1 (
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    constitution_id TEXT NOT NULL,
                    revision_id TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    bootstrap_principal_id TEXT NOT NULL,
                    bootstrap_proof_hash TEXT NOT NULL,
                    bootstrapped_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, environment)
                );
                """
            )

    def bootstrap(
        self,
        constitution: TenantGovernanceConstitutionV1,
        *,
        bootstrap_principal_id: str,
        bootstrap_proof_hash: str,
    ) -> TenantGovernanceConstitutionV1:
        key = self._trusted_deployment_keys.get(constitution.deployment_key_id)
        if key is None or not hmac.compare_digest(
            constitution.signature,
            _signature(key, constitution.content_hash),
        ):
            raise ValueError("constitution_signature_invalid")
        principal = _required(bootstrap_principal_id, "bootstrap_principal_id")
        proof_hash = _sha256(bootstrap_proof_hash, "bootstrap_proof_hash")
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                """
                SELECT payload_json FROM tenant_governance_constitutions_v1
                 WHERE tenant_id = ? AND environment = ?
                """,
                (constitution.tenant_id, constitution.environment),
            ).fetchone()
            if existing is not None:
                raise ValueError("constitution_already_bootstrapped")
            connection.execute(
                """
                INSERT INTO tenant_governance_constitutions_v1 (
                    tenant_id, environment, constitution_id, revision_id,
                    content_hash, payload_json, bootstrap_principal_id,
                    bootstrap_proof_hash, bootstrapped_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    constitution.tenant_id,
                    constitution.environment,
                    constitution.constitution_id,
                    constitution.revision_id,
                    constitution.content_hash,
                    canonical_json(constitution.to_dict()),
                    principal,
                    proof_hash,
                    _iso(_now()),
                ),
            )
        return constitution

    def require_active(self, tenant_id: str, environment: str) -> TenantGovernanceConstitutionV1:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT payload_json FROM tenant_governance_constitutions_v1
                 WHERE tenant_id = ? AND environment = ?
                """,
                (_required(tenant_id, "tenant_id"), _required(environment, "environment")),
            ).fetchone()
        if row is None:
            raise ValueError("tenant_governance_constitution_missing")
        constitution = TenantGovernanceConstitutionV1(**json.loads(str(row["payload_json"])))
        key = self._trusted_deployment_keys.get(constitution.deployment_key_id)
        if key is None or not hmac.compare_digest(
            constitution.signature,
            _signature(key, constitution.content_hash),
        ):
            raise ValueError("constitution_signature_invalid")
        return constitution


class SQLiteGovernedConfigurationCommandStore:
    """Durable candidate/action binding for idempotent meta-actions."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=30.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 5000")
        try:
            connection.execute("PRAGMA journal_mode = WAL")
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc).lower():
                raise
        try:
            yield connection
        except Exception:
            connection.rollback()
            raise
        else:
            connection.commit()
        finally:
            connection.close()

    def _init_schema(self) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS governed_configuration_commands_v1 (
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    command_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    command_fingerprint TEXT NOT NULL,
                    record_type TEXT NOT NULL,
                    record_id TEXT NOT NULL,
                    candidate_hash TEXT NOT NULL,
                    compiled_content_hash TEXT NOT NULL,
                    candidate_json TEXT NOT NULL,
                    compiled_json TEXT NOT NULL,
                    requested_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, environment, command_id),
                    UNIQUE (tenant_id, action_id)
                )
                """
            )

    def bind(
        self,
        *,
        tenant_id: str,
        environment: str,
        command_id: str,
        action_id: str,
        command_fingerprint: str,
        record: CompiledProductRecordV1,
        candidate: Mapping[str, Any],
        requested_by: str,
    ) -> tuple[dict[str, Any], bool]:
        values = (
            _required(tenant_id, "tenant_id"),
            _required(environment, "environment"),
            _required(command_id, "command_id"),
        )
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT * FROM governed_configuration_commands_v1
                 WHERE tenant_id = ? AND environment = ? AND command_id = ?
                """,
                values,
            ).fetchone()
            if row is not None:
                if str(row["command_fingerprint"]) != command_fingerprint:
                    raise ValueError("configuration_command_id_conflict")
                return self._row(row), True
            connection.execute(
                """
                INSERT INTO governed_configuration_commands_v1 (
                    tenant_id, environment, command_id, action_id,
                    command_fingerprint, record_type, record_id, candidate_hash,
                    compiled_content_hash, candidate_json, compiled_json,
                    requested_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    values[0],
                    values[1],
                    values[2],
                    action_id,
                    command_fingerprint,
                    record.record_type,
                    record.record_id,
                    sha256_payload(candidate),
                    record.content_hash,
                    canonical_json(dict(candidate)),
                    canonical_json(record.to_dict()),
                    requested_by,
                    _iso(_now()),
                ),
            )
            row = connection.execute(
                """
                SELECT * FROM governed_configuration_commands_v1
                 WHERE tenant_id = ? AND environment = ? AND command_id = ?
                """,
                values,
            ).fetchone()
        return self._row(row), False

    def for_action(self, tenant_id: str, action_id: str) -> dict[str, Any]:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT * FROM governed_configuration_commands_v1
                 WHERE tenant_id = ? AND action_id = ?
                """,
                (_required(tenant_id, "tenant_id"), _required(action_id, "action_id")),
            ).fetchone()
        if row is None:
            raise ValueError("governed_configuration_action_missing")
        return self._row(row)

    def get(
        self,
        *,
        tenant_id: str,
        environment: str,
        command_id: str,
    ) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT * FROM governed_configuration_commands_v1
                 WHERE tenant_id = ? AND environment = ? AND command_id = ?
                """,
                (
                    _required(tenant_id, "tenant_id"),
                    _required(environment, "environment"),
                    _required(command_id, "command_id"),
                ),
            ).fetchone()
        return self._row(row) if row is not None else None

    @staticmethod
    def _row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "tenant_id": str(row["tenant_id"]),
            "environment": str(row["environment"]),
            "command_id": str(row["command_id"]),
            "action_id": str(row["action_id"]),
            "command_fingerprint": str(row["command_fingerprint"]),
            "record_type": str(row["record_type"]),
            "record_id": str(row["record_id"]),
            "candidate_hash": str(row["candidate_hash"]),
            "compiled_content_hash": str(row["compiled_content_hash"]),
            "candidate": json.loads(str(row["candidate_json"])),
            "compiled": json.loads(str(row["compiled_json"])),
            "requested_by": str(row["requested_by"]),
            "created_at": str(row["created_at"]),
        }


@dataclass(frozen=True)
class GovernedConfigurationMutationResult:
    record: StoredActionRecord
    compiled_content_hash: str
    active_content_hash: str = ""
    source_readback_verified: bool = False
    connector_invocation_count: int = 0
    idempotent_replay: bool = False


class GovernedConfigurationMutationService:
    def __init__(
        self,
        *,
        constitution_store: Any,
        command_store: Any,
        product_control_plane: YuvinProductControlPlaneService,
        product_trust_registry: Any,
        transition_service: CanonicalActionTransitionService,
        descriptor_store: SQLiteActionDescriptorStore,
        authority_store: Any,
        authority_closure: CanonicalAuthorityClosureService,
        governance_binding_store: SQLiteGovernanceActionBindingStore,
        reservation_service: CanonicalConsequenceReservationService,
        execution_service: CanonicalActionExecutionMembrane,
        readback_service: CanonicalActionReadbackTransitionService,
        connector_connection_store: SQLiteConnectionBindingStore | None = None,
        connection_activation_service: ActionPackConnectionActivationService | None = None,
        configuration_registry: Any | None = None,
        clock: Callable[[], datetime] = _now,
    ) -> None:
        self.constitution_store = constitution_store
        self.command_store = command_store
        self.product_control_plane = product_control_plane
        self.product_trust_registry = product_trust_registry
        if configuration_registry is not None:
            self.configuration_registry = configuration_registry
        elif hasattr(product_trust_registry, "state_store"):
            self.configuration_registry = (
                PostgreSQLGovernedConfigurationRegistryCoordinator(
                    product_control_store=product_control_plane.store,
                    product_trust_registry=product_trust_registry,
                )
            )
        else:
            self.configuration_registry = (
                SQLiteGovernedConfigurationRegistryCoordinator(
                    product_control_store=product_control_plane.store,
                    product_trust_registry=product_trust_registry,
                )
            )
        self.transition_service = transition_service
        self.descriptor_store = descriptor_store
        self.authority_store = authority_store
        self.authority_closure = authority_closure
        self.governance_binding_store = governance_binding_store
        self.reservation_service = reservation_service
        self.execution_service = execution_service
        self.readback_service = readback_service
        self.connector_connection_store = connector_connection_store
        self.connection_activation_service = connection_activation_service
        self._clock = clock

    def submit(
        self,
        *,
        record_type: str,
        candidate: Mapping[str, Any],
        actor: TrustedActionPrincipal,
        command_id: str,
        command_fingerprint: str = "",
    ) -> GovernedConfigurationMutationResult:
        record = self._compile(record_type, candidate)
        if actor.tenant_id != record.tenant_id:
            raise ValueError("configuration_actor_tenant_mismatch")
        constitution = self.constitution_store.require_active(record.tenant_id, record.environment)
        action_type = f"configuration.{record.record_type}.activate"
        target = {
            "record_type": record.record_type,
            "record_id": record.record_id,
            "revision_id": record.revision_id,
        }
        parameters = {
            "candidate_hash": sha256_payload(candidate),
            "compiled_content_hash": record.content_hash,
            "constitution_hash": constitution.content_hash,
            "temporal_semantics": str(candidate.get("temporal_semantics") or "REAUTHORIZE_NOT_DISPATCHED"),
        }
        fingerprint = str(command_fingerprint or "").strip() or sha256_payload(
            {
                "tenant_id": record.tenant_id,
                "environment": record.environment,
                "command_id": command_id,
                "record_type": record.record_type,
                "record_id": record.record_id,
                "candidate_hash": parameters["candidate_hash"],
                "compiled_content_hash": record.content_hash,
                "requested_by": actor.principal_id,
            }
        )
        action_id = stable_id(
            "governed_configuration_action",
            {
                "tenant_id": record.tenant_id,
                "environment": record.environment,
                "command_id": command_id,
                "command_fingerprint": fingerprint,
            },
            n=32,
        )
        bound, replay = self.command_store.bind(
            tenant_id=record.tenant_id,
            environment=record.environment,
            command_id=command_id,
            action_id=action_id,
            command_fingerprint=fingerprint,
            record=record,
            candidate=candidate,
            requested_by=actor.principal_id,
        )
        action_id = bound["action_id"]
        identity = ActionIdentity(
            tenant_id=record.tenant_id,
            action_id=action_id,
            process_id=stable_id("configuration_process", command_id, n=24),
            proposal_id=stable_id("configuration_proposal", fingerprint, n=24),
            action_type=action_type,
            requested_by_principal_id=actor.principal_id,
            scope_id=f"configuration:{record.environment}",
            target_hash=canonical_payload_hash(target),
            parameters_hash=canonical_payload_hash(parameters),
            intent_fingerprint=sha256_payload(
                {
                    "authority_domain": f"{record.tenant_id}:{record.environment}",
                    "record_type": record.record_type,
                    "record_id": record.record_id,
                    "compiled_content_hash": record.content_hash,
                }
            ),
        )
        self.transition_service.create(
            CreateActionCommand(
                identity=identity,
                command_id=f"create:{command_id}",
                reason_code="proposal_admitted",
            ),
            principal=_component(record.tenant_id, "configuration_intake", "create_action"),
        )
        self.descriptor_store.bind_descriptor(identity, target=target, parameters=parameters)
        current = self._ensure_pending_approval(
            identity=identity,
            record=record,
            constitution=constitution,
        )
        return GovernedConfigurationMutationResult(
            record=current,
            compiled_content_hash=record.content_hash,
            idempotent_replay=replay,
        )

    def resume(self, *, tenant_id: str, action_id: str) -> GovernedConfigurationMutationResult:
        binding = self.command_store.for_action(tenant_id, action_id)
        record = self.transition_service.get_action(tenant_id, action_id)
        if record is None:
            raise ValueError("governed_configuration_action_missing")
        if record.state is ActionState.VERIFIED:
            active = self._active(binding)
            return GovernedConfigurationMutationResult(
                record=record,
                compiled_content_hash=binding["compiled_content_hash"],
                active_content_hash=active.content_hash if active else "",
                source_readback_verified=bool(active and active.content_hash == binding["compiled_content_hash"]),
                connector_invocation_count=1,
                idempotent_replay=True,
            )
        effect_id = record.identity.intent_fingerprint
        operation_id = f"configuration.{binding['record_type']}.activate"
        attempt_id = stable_id("configuration_attempt", binding["command_fingerprint"], n=24)
        readback_plan_id = stable_id("configuration_readback_plan", binding["command_fingerprint"], n=24)

        if record.state is ActionState.AUTHORIZED:
            reserved = self.reservation_service.reserve_after_authorization(
                ConsequenceReservationCommand(
                    tenant_id=tenant_id,
                    action_id=action_id,
                    expected_state_version=record.state_version,
                    command_id=f"reserve:{binding['command_id']}",
                    effect_id=effect_id,
                    semantic_lock_id=f"config:{binding['environment']}:{binding['record_type']}:{binding['record_id']}",
                    source_system="governed_configuration_gateway",
                )
            )
            record = reserved.record
        execution_command = ExecutionAttemptCommand(
            tenant_id=tenant_id,
            action_id=action_id,
            expected_state_version=(
                record.state_version
                if record.state is ActionState.RESERVED
                else max(1, record.state_version - 1)
            ),
            attempt_id=attempt_id,
            connector_id=CONFIGURATION_CONNECTOR_ID,
            operation_id=operation_id,
            effect_id=effect_id,
            idempotency_key=binding["command_id"],
            request_hash=binding["command_fingerprint"],
            readback_plan_id=readback_plan_id,
            source_system="governed_configuration_connector",
        )
        if record.state is ActionState.RESERVED:
            executed = self.execution_service.execute_reserved(
                execution_command,
                executor=lambda _context: self._apply_configuration(binding),
            )
            record = executed.record
        if record.state is ActionState.EXECUTING:
            journal = self.product_control_plane.store.get_command_journal(
                tenant_id=binding["tenant_id"],
                environment=binding["environment"],
                command_id=binding["command_id"],
            )
            active = self._active(binding)
            committed = bool(
                journal is not None
                and journal.fingerprint == binding["command_fingerprint"]
                and active is not None
                and active.content_hash == binding["compiled_content_hash"]
            )
            recovered = self.execution_service.recover_executing_to_readback(
                execution_command,
                expected_state_version=record.state_version,
                observation={
                    "outcome": (
                        "response_observed"
                        if committed
                        else "effect_possible_unknown"
                    ),
                },
                reason_code=(
                    "connector_response_observed"
                    if committed
                    else "effect_possible_unknown"
                ),
            )
            record = recovered.record
        if record.state is not ActionState.READBACK_PENDING:
            raise ValueError(f"configuration_action_not_executable:{record.state.value}")

        active = self._active(binding)
        observed_hash = active.content_hash if active is not None else ""
        consistent = observed_hash == binding["compiled_content_hash"]
        decision = ReadbackDecision(
            decision_id=stable_id(
                "configuration_readback_decision",
                {
                    "tenant_id": tenant_id,
                    "action_id": action_id,
                    "active_content_hash": observed_hash,
                    "expected_content_hash": binding["compiled_content_hash"],
                },
                n=24,
            ),
            plan_id=readback_plan_id,
            contract_id="yuvin.configuration.readback.v1",
            source_system=CONFIGURATION_SOURCE_SYSTEM,
            observed=bool(active),
            commit_token_observed=consistent,
            state={
                "record_type": binding["record_type"],
                "record_id": binding["record_id"],
                "active_content_hash": observed_hash,
            },
            consistency_status="consistent" if consistent else "diverged",
            verification_status="readback_verified" if consistent else "needs_compensation",
            reason="exact_active_configuration_hash_observed" if consistent else "active_configuration_hash_diverged",
            needs_compensation=not consistent,
            metadata=source_bound_readback_metadata(
                action_id=action_id,
                effect_id=effect_id,
                operation_id=operation_id,
                commit_token=binding["command_id"],
                readback_plan_id=readback_plan_id,
                source_system=CONFIGURATION_SOURCE_SYSTEM,
                metadata={
                    "expected_content_hash": binding["compiled_content_hash"],
                    "observed_content_hash": observed_hash,
                },
            ),
        )
        readback = self.readback_service.apply(
            ReadbackTransitionCommand(
                tenant_id=tenant_id,
                action_id=action_id,
                expected_state_version=record.state_version,
                effect_id=effect_id,
                operation_id=operation_id,
                commit_token=binding["command_id"],
                readback_plan_id=readback_plan_id,
                source_system=CONFIGURATION_SOURCE_SYSTEM,
                decision=decision,
                attempt_id=attempt_id,
                trusted_source_systems=(CONFIGURATION_SOURCE_SYSTEM,),
            )
        )
        return GovernedConfigurationMutationResult(
            record=readback.record,
            compiled_content_hash=binding["compiled_content_hash"],
            active_content_hash=observed_hash,
            source_readback_verified=consistent and readback.record.state is ActionState.VERIFIED,
            connector_invocation_count=1,
        )

    def _ensure_pending_approval(
        self,
        *,
        identity: ActionIdentity,
        record: CompiledProductRecordV1,
        constitution: TenantGovernanceConstitutionV1,
    ) -> StoredActionRecord:
        current = self.transition_service.get_action(identity.tenant_id, identity.action_id)
        if current is None:
            raise ValueError("configuration_meta_action_missing")
        evidence_ref = _artifact(
            identity,
            ArtifactKind.EVIDENCE_DECISION,
            "configuration_candidate_compiled",
            record.content_hash,
        )
        approval_ref = _artifact(
            identity,
            ArtifactKind.APPROVAL_REQUEST,
            "constitution_approval_required",
            constitution.content_hash,
        )
        if current.state is ActionState.PROPOSED:
            current = self.transition_service.transition(
                TransitionActionCommand(
                    tenant_id=identity.tenant_id,
                    action_id=identity.action_id,
                    expected_state=ActionState.PROPOSED,
                    expected_state_version=current.state_version,
                    to_state=ActionState.EVIDENCE_VERIFIED,
                    command_id=f"evidence:{identity.action_id}",
                    reason_code="evidence_admitted",
                    evidence=TransitionEvidence(refs=(evidence_ref,)),
                ),
                principal=_component(identity.tenant_id, "configuration_compiler", "evidence_verifier"),
            ).record
        if current.state is ActionState.EVIDENCE_VERIFIED:
            current = self.transition_service.transition(
                TransitionActionCommand(
                    tenant_id=identity.tenant_id,
                    action_id=identity.action_id,
                    expected_state=ActionState.EVIDENCE_VERIFIED,
                    expected_state_version=current.state_version,
                    to_state=ActionState.PENDING_APPROVAL,
                    command_id=f"approval-request:{identity.action_id}",
                    reason_code="approval_required",
                    evidence=TransitionEvidence(refs=(evidence_ref, approval_ref)),
                ),
                principal=_component(identity.tenant_id, "configuration_kernel", "action_kernel"),
            ).record
        if current.state is ActionState.PENDING_APPROVAL:
            self._ensure_authority_chain(
                action=current,
                record=record,
                constitution=constitution,
                evidence_ref=evidence_ref,
            )
        return current

    def _ensure_authority_chain(
        self,
        *,
        action: StoredActionRecord,
        record: CompiledProductRecordV1,
        constitution: TenantGovernanceConstitutionV1,
        evidence_ref: ArtifactRef,
    ) -> None:
        existing = self.authority_store.governance_snapshot(
            action.identity.tenant_id,
            action.identity.action_id,
        )
        if existing is not None:
            if existing.state_version != action.state_version:
                raise ValueError("configuration_authority_context_stale")
            return
        identity = action.identity
        binding = GovernanceActionBindingV1.issue(
            tenant_id=identity.tenant_id,
            environment=constitution.environment,
            scope_id=identity.scope_id,
            connector_id=CONFIGURATION_CONNECTOR_ID,
            action_type=identity.action_type,
            workflow_id=f"constitution:{constitution.constitution_id}",
            workflow_revision_id=constitution.revision_id,
            policy_id=f"{constitution.constitution_id}:meta-policy",
            approval_route_id=f"{constitution.constitution_id}:meta-route",
            connection_binding_hash=sha256_payload(
                {
                    "tenant_id": identity.tenant_id,
                    "environment": constitution.environment,
                    "connector_id": CONFIGURATION_CONNECTOR_ID,
                }
            ),
            activated_by=f"constitution:{constitution.content_hash}",
            activated_at=constitution.issued_at,
        )
        self.governance_binding_store.activate(binding)
        context = GovernanceContextSnapshotV2.issue(
            tenant_id=identity.tenant_id,
            environment=constitution.environment,
            workflow_id=binding.workflow_id,
            workflow_revision_id=binding.workflow_revision_id,
            action_id=identity.action_id,
            proposal_id=identity.proposal_id,
            action_type=identity.action_type,
            effect_id=identity.intent_fingerprint,
            operation_id=identity.action_type,
            target_hash=identity.target_hash,
            parameters_hash=identity.parameters_hash,
            connector_id=CONFIGURATION_CONNECTOR_ID,
            connector_release_id=CONFIGURATION_CONNECTOR_RELEASE_ID,
            connector_contract_hash=sha256_payload(
                {
                    "connector_id": CONFIGURATION_CONNECTOR_ID,
                    "release_id": CONFIGURATION_CONNECTOR_RELEASE_ID,
                    "operation": identity.action_type,
                }
            ),
            connection_binding_hash=binding.connection_binding_hash,
            requester_principal_id=identity.requested_by_principal_id,
            identity_facts_hash=sha256_payload(
                {
                    "principal_id": identity.requested_by_principal_id,
                    "constitution_hash": constitution.content_hash,
                }
            ),
            evidence_digest=sha256_payload(evidence_ref.to_dict()),
            state_version=action.state_version,
            captured_at=_iso(self._clock()),
        )
        policy = PolicyDecisionReceiptV2.issue(
            context=context,
            policy_id=binding.policy_id,
            policy_revision_id=constitution.revision_id,
            policy_hash=constitution.content_hash,
            evaluator_build_hash=sha256_payload({"build": "yuvin.constitution_policy.v1"}),
            ruleset_hash=sha256_payload(
                {
                    "required_roles": constitution.required_roles,
                    "quorum": constitution.quorum,
                    "self_approval_allowed": constitution.self_approval_allowed,
                }
            ),
            decision="require_approval",
            matched_rule_ids=("tenant_governance_constitution",),
            reason_codes=("constitution_approval_required",),
            approval_route_id=binding.approval_route_id,
            evaluated_at=_iso(self._clock()),
            max_authorization_lifetime_seconds=constitution.approval_ttl_seconds,
            issuer_key_id=constitution.deployment_key_id,
        )
        self.authority_store.put_governance_snapshot(context)
        self.authority_store.put_policy_decision(policy)
        self.authority_closure.configure_route(
            tenant_id=identity.tenant_id,
            action_id=identity.action_id,
            route_id=binding.approval_route_id,
            route_revision_id=constitution.revision_id,
            route_hash=constitution.content_hash,
            steps=(
                ApprovalRouteStepV2(
                    step_id="constitution-approval",
                    required_roles=constitution.required_roles,
                    quorum=constitution.quorum,
                    self_approval_allowed=constitution.self_approval_allowed,
                    expires_in_seconds=constitution.approval_ttl_seconds,
                ),
            ),
        )

    def _compile(self, record_type: str, candidate: Mapping[str, Any]) -> CompiledProductRecordV1:
        normalized = _required(record_type, "record_type")
        if normalized == "policy":
            if not bool(dict(candidate.get("test_report") or {}).get("passed")):
                raise ProductControlPlaneError(
                    "policy_tests_required",
                    "Policy revision cannot activate without passing tests.",
                )
            contract = compile_policy_ir_v1(dict(candidate))
            return CompiledProductRecordV1(
                schema_version=contract.schema_version,
                tenant_id=contract.tenant_id,
                environment=contract.environment,
                record_type="policy",
                record_id=contract.policy_id,
                revision_id=contract.revision_id,
                content_hash=contract.content_hash,
                payload=contract.to_dict(),
            )
        if normalized == "approval_route":
            contract = compile_approval_route_v1(dict(candidate))
            return CompiledProductRecordV1(
                schema_version=contract.schema_version,
                tenant_id=contract.tenant_id,
                environment=contract.environment,
                record_type="approval_route",
                record_id=contract.route_id,
                revision_id=contract.revision_id,
                content_hash=contract.content_hash,
                payload=contract.to_dict(),
            )
        if normalized == "identity_provider":
            contract = compile_identity_provider_contract_v1(dict(candidate))
            return CompiledProductRecordV1(
                schema_version=contract.schema_version,
                tenant_id=contract.tenant_id,
                environment=contract.environment,
                record_type="identity_provider",
                record_id=contract.provider_id,
                revision_id=contract.revision_id,
                content_hash=contract.content_hash,
                payload=contract.to_dict(),
            )
        if normalized == "evidence_source":
            contract = compile_evidence_source_contract_v1(dict(candidate))
            return CompiledProductRecordV1(
                schema_version=contract.schema_version,
                tenant_id=contract.tenant_id,
                environment=contract.environment,
                record_type="evidence_source",
                record_id=contract.source_id,
                revision_id=contract.revision_id,
                content_hash=contract.content_hash,
                payload=contract.to_dict(),
            )
        if normalized == "outcome_verification":
            contract = compile_outcome_verification_contract_v1(dict(candidate))
            return CompiledProductRecordV1(
                schema_version=contract.schema_version,
                tenant_id=contract.tenant_id,
                environment=contract.environment,
                record_type="outcome_verification",
                record_id=contract.verification_id,
                revision_id=contract.revision_id,
                content_hash=contract.content_hash,
                payload=contract.to_dict(),
            )
        if normalized == "connector_bundle":
            bundle = ConnectorBundleV1.from_mapping(dict(candidate))
            return CompiledProductRecordV1(
                schema_version=bundle.schema_version,
                tenant_id=bundle.tenant_id,
                environment=bundle.environment_id,
                record_type="connector_bundle",
                record_id=bundle.connector_id,
                revision_id=bundle.release_hash,
                content_hash=bundle.content_hash,
                payload=bundle.to_dict(),
            )
        if normalized == "connector_connection":
            return compile_connector_connection_candidate_v1(dict(candidate))
        compilers = {
            "workflow_qualification": self.product_control_plane.compile_workflow_qualification,
            "worker_topology": self.product_control_plane.compile_worker_topology,
            "console_migration": self.product_control_plane.compile_console_migration_decision,
        }
        compiler = compilers.get(normalized)
        if compiler is None:
            raise ValueError("governed_configuration_record_type_unsupported")
        compiled = compiler(dict(candidate))
        return compiled

    def _apply_configuration(self, binding: Mapping[str, Any]) -> dict[str, Any]:
        record = CompiledProductRecordV1(**dict(binding["compiled"]))
        recompiled = self._compile(binding["record_type"], binding["candidate"])
        if recompiled.content_hash != record.content_hash:
            raise ValueError("configuration_compiled_content_drift")
        current_lease = self.authority_store.current_authorization_lease(
            binding["tenant_id"],
            binding["action_id"],
        )
        if current_lease is None:
            raise ValueError("configuration_authorization_lease_missing")
        lease = self.authority_closure.require_live_lease(
            tenant_id=binding["tenant_id"],
            action_id=binding["action_id"],
            state_version=current_lease.expected_state_version,
        )
        result_metadata = {
            "schema_version": "yuvin.governed_configuration_connector_result.v1",
            "meta_action_id": binding["action_id"],
            "record_type": binding["record_type"],
            "record_id": binding["record_id"],
            "writer": "governed_configuration_connector",
            "canonical_action_state_mutated": False,
        }
        if record.record_type == "connector_connection":
            if self.connection_activation_service is None:
                raise ValueError("connector_connection_activation_service_unavailable")
            activation = self.connection_activation_service.activate(
                binding["candidate"],
                actor_id=binding["requested_by"],
            )
            journal = self.product_control_plane.store.record_command_journal(
                tenant_id=binding["tenant_id"],
                environment=binding["environment"],
                command_id=binding["command_id"],
                fingerprint=binding["command_fingerprint"],
                result={
                    **result_metadata,
                    "binding_hash": activation.binding_hash,
                    "connector_id": activation.connector_id,
                    "connection_id": activation.connection_id,
                    "idempotent": activation.idempotent,
                },
            )
        elif record.record_type in CANONICAL_TRUST_RECORD_TYPES:
            journal = self.configuration_registry.activate_and_project(
                record=record,
                canonical_contract=record.payload,
                workflow_id=_required(
                    record.payload.get("workflow_id")
                    or record.payload.get("provider_id"),
                    "workflow_id",
                ),
                actor_id=binding["requested_by"],
                command_id=binding["command_id"],
                fingerprint=binding["command_fingerprint"],
                authorization_lease_hash=lease.lease_hash,
                result_metadata=result_metadata,
            )
        else:
            journal = self.product_control_plane.store.activate_record_and_record_command(
                record,
                actor_id=binding["requested_by"],
                command_id=binding["command_id"],
                fingerprint=binding["command_fingerprint"],
                require_approval_hash=lease.lease_hash,
                result_metadata=result_metadata,
            )
        return journal.result

    def _active(self, binding: Mapping[str, Any]) -> CompiledProductRecordV1 | None:
        if binding["record_type"] == "connector_connection":
            if self.connector_connection_store is None:
                return None
            active_binding = self.connector_connection_store.get(
                tenant_id=binding["tenant_id"],
                connection_id=binding["record_id"],
            )
            if active_binding is None:
                return None
            return CompiledProductRecordV1(
                schema_version=active_binding.schema_version,
                tenant_id=active_binding.tenant_id,
                environment=binding["environment"],
                record_type="connector_connection",
                record_id=active_binding.connection_id,
                revision_id=str(active_binding.state_version),
                content_hash=active_binding.binding_hash,
                payload={
                    **active_binding.to_dict(),
                    "environment_id": binding["environment"],
                    "external_authority_domain_id": (
                        active_binding.external_authority_domain_id
                    ),
                },
            )
        if binding["record_type"] in CANONICAL_TRUST_RECORD_TYPES:
            workflow_id = _required(
                dict(binding["compiled"]).get("payload", {}).get("workflow_id")
                or dict(binding["compiled"]).get("payload", {}).get("provider_id"),
                "workflow_id",
            )
            report = self.configuration_registry.reconcile(
                tenant_id=binding["tenant_id"],
                environment=binding["environment"],
                workflow_id=workflow_id,
                record_type=binding["record_type"],
                record_id=binding["record_id"],
            )
            if report.status != "aligned":
                return None
            active = self.product_trust_registry.get_active(
                tenant_id=binding["tenant_id"],
                environment=binding["environment"],
                workflow_id=workflow_id,
                contract_kind=binding["record_type"],
                contract_id=binding["record_id"],
            )
            if active is None:
                return None
            return CompiledProductRecordV1(
                schema_version=str(active.payload["schema_version"]),
                tenant_id=active.tenant_id,
                environment=active.environment,
                record_type=active.contract_kind,
                record_id=active.contract_id,
                revision_id=active.revision_id,
                content_hash=active.content_hash,
                payload=dict(active.payload),
            )
        return self.product_control_plane.store.get_active(
            tenant_id=binding["tenant_id"],
            environment=binding["environment"],
            record_type=binding["record_type"],
            record_id=binding["record_id"],
        )


@dataclass
class GovernedConfigurationRuntime:
    constitution_signing_key: bytes
    constitution_store: SQLiteTenantGovernanceConstitutionStore
    mutation_service: GovernedConfigurationMutationService
    connector_connection_store: SQLiteConnectionBindingStore
    connector_secret_provider: EncryptedDeveloperSecretProvider
    connection_activation_service: ActionPackConnectionActivationService
    action_command_service: ActionCommandService
    product_control_plane: YuvinProductControlPlaneService
    product_trust_registry: SQLiteProductTrustRegistry
    transition_service: CanonicalActionTransitionService
    authority_service: ProofCarryingActionAuthorityService
    action_query_service: ActionQueryService
    descriptor_store: SQLiteActionDescriptorStore
    proof_hold_store: SQLiteProofHoldStore

    @classmethod
    def build_for_tests(
        cls,
        path: str | Path,
        *,
        constitution_signing_key: bytes,
        authority_signing_key: bytes,
    ) -> "GovernedConfigurationRuntime":
        database_path = Path(path)
        resolver = DurableCompositeArtifactResolver(
            durable=SQLiteActionArtifactRegistry(database_path),
            fallback=SafeSelfResolvingArtifactResolver(),
        )
        state_store = SQLiteActionStateStore(database_path)
        transition_service = CanonicalActionTransitionService(
            store=state_store,
            artifact_resolver=resolver,
        )
        authority_store = SQLiteActionAuthorityStore(database_path)
        authority_closure = CanonicalAuthorityClosureService(
            store=authority_store,
            issuer_key_id="test-authority-key",
        )
        authority_service = ProofCarryingActionAuthorityService(
            closure_service=authority_closure,
            attestation_signing_key=authority_signing_key,
            issuer_key_id="test-authority-key",
            require_identity_assurance=False,
        )
        transition_service.set_authorization_evidence_validator(authority_service)
        descriptor_store = SQLiteActionDescriptorStore(database_path)
        proof_hold_store = SQLiteProofHoldStore(database_path)
        action_command_service = ActionCommandService(
            transition_service=transition_service,
            descriptor_store=descriptor_store,
            proof_hold_store=proof_hold_store,
            command_journal=SQLiteActionCommandJournal(database_path),
            artifact_resolver=resolver,
            authority_service=authority_service,
        )
        action_query_service = ActionQueryService(
            store=state_store,
            descriptor_store=descriptor_store,
            proof_hold_store=proof_hold_store,
            reader_policy=ActionReaderPolicy("required"),
        )
        product_control_plane = YuvinProductControlPlaneService(
            SQLiteProductControlPlaneStore(database_path)
        )
        product_trust_registry = SQLiteProductTrustRegistry(database_path)
        connector_connection_store = SQLiteConnectionBindingStore(database_path)
        connector_secret_provider = EncryptedDeveloperSecretProvider(
            database_path.parent / "connector_secrets"
        )
        connection_activation_service = ActionPackConnectionActivationService(
            connection_binding_store=connector_connection_store,
            secret_providers={
                "developer_encrypted": connector_secret_provider,
            },
        )
        constitution_store = SQLiteTenantGovernanceConstitutionStore(
            database_path,
            trusted_deployment_keys={"deployment-root-1": constitution_signing_key},
        )
        mutation_service = GovernedConfigurationMutationService(
            constitution_store=constitution_store,
            command_store=SQLiteGovernedConfigurationCommandStore(database_path),
            product_control_plane=product_control_plane,
            product_trust_registry=product_trust_registry,
            transition_service=transition_service,
            descriptor_store=descriptor_store,
            authority_store=authority_store,
            authority_closure=authority_closure,
            governance_binding_store=SQLiteGovernanceActionBindingStore(database_path),
            reservation_service=CanonicalConsequenceReservationService(
                store=state_store,
                artifact_resolver=resolver,
                authorization_liveness_validator=authority_service,
            ),
            execution_service=CanonicalActionExecutionMembrane(
                store=state_store,
                artifact_resolver=resolver,
            ),
            readback_service=CanonicalActionReadbackTransitionService(
                store=state_store,
                artifact_resolver=resolver,
            ),
            connector_connection_store=connector_connection_store,
            connection_activation_service=connection_activation_service,
        )
        return cls(
            constitution_signing_key=constitution_signing_key,
            constitution_store=constitution_store,
            mutation_service=mutation_service,
            connector_connection_store=connector_connection_store,
            connector_secret_provider=connector_secret_provider,
            connection_activation_service=connection_activation_service,
            action_command_service=action_command_service,
            product_control_plane=product_control_plane,
            product_trust_registry=product_trust_registry,
            transition_service=transition_service,
            authority_service=authority_service,
            action_query_service=action_query_service,
            descriptor_store=descriptor_store,
            proof_hold_store=proof_hold_store,
        )


def _component(tenant_id: str, principal_id: str, role: str) -> ComponentPrincipalContext:
    return ComponentPrincipalContext(
        tenant_id=tenant_id,
        principal_id=f"kernel:{principal_id}",
        component_class=principal_id,
        allowed_transition_roles=(role,),
    )


def _artifact(
    identity: ActionIdentity,
    kind: ArtifactKind,
    reason: str,
    content_hash: str,
) -> ArtifactRef:
    return ArtifactRef(
        tenant_id=identity.tenant_id,
        kind=kind,
        artifact_id=stable_id(
            "governed_configuration_artifact",
            {
                "action_id": identity.action_id,
                "kind": kind.value,
                "reason": reason,
                "content_hash": content_hash,
            },
            n=24,
        ),
        subject_action_id=identity.action_id,
        subject_effect_id=identity.intent_fingerprint,
        source_system="governed_configuration_kernel",
        content_sha256=content_hash,
    )


__all__ = [
    "CONFIGURATION_CONNECTOR_ID",
    "CONFIGURATION_CONNECTOR_RELEASE_ID",
    "CONFIGURATION_SOURCE_SYSTEM",
    "GovernedConfigurationMutationResult",
    "GovernedConfigurationMutationService",
    "GovernedConfigurationRuntime",
    "SQLiteGovernedConfigurationCommandStore",
    "SQLiteTenantGovernanceConstitutionStore",
    "TENANT_GOVERNANCE_CONSTITUTION_SCHEMA_VERSION",
    "TenantGovernanceConstitutionV1",
]
