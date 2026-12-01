"""One app-owned persistence graph for Yuvin semantic repositories."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class YuvinPersistenceBundle:
    backend_id: str
    transaction_domain_id: str
    action_store: Any
    authority_store: Any
    artifact_registry: Any
    command_journal: Any
    command_work_queue: Any
    transition_outbox: Any
    event_inbox: Any
    dispatch_replay_store: Any
    connector_connection_store: Any
    process_lease_store: Any | None
    internal_outbox_consumer: Any | None
    dead_letter_intervention_store: Any | None
    product_trust_registry: Any
    product_control_store: Any
    governed_configuration_command_store: Any
    action_descriptor_store: Any
    proposal_intake_store: Any
    governance_action_binding_store: Any
    trusted_evidence_source_resolver: Any
    proof_hold_store: Any
    closure_evidence_store: Any
    recovery_case_store: Any
    consequence_assurance_profile_store: Any

    @classmethod
    def sqlite(
        cls,
        path: str | Path,
        *,
        allow_direct_product_trust_activation: bool = False,
    ) -> "YuvinPersistenceBundle":
        from yuvin.kernel.action_artifact_store import (
            SQLiteActionArtifactRegistry,
        )
        from yuvin.kernel.action_authority_store import (
            SQLiteActionAuthorityStore,
        )
        from yuvin.kernel.action_command_journal import (
            SQLiteActionCommandJournal,
        )
        from yuvin.kernel.action_command_work import (
            SQLiteActionCommandWorkQueue,
        )
        from yuvin.kernel.action_state_store import SQLiteActionStateStore
        from yuvin.kernel.action_transition_outbox import (
            SQLiteActionTransitionOutbox,
        )
        from yuvin.kernel.action_event_inbox import (
            SQLiteActionEventInbox,
        )
        from yuvin.kernel.connector_worker import (
            SQLiteDispatchReplayStore,
        )
        from yuvin.kernel.connector_connections import (
            SQLiteConnectionBindingStore,
        )
        from yuvin.kernel.product_trust_contracts import (
            SQLiteProductTrustRegistry,
        )
        from yuvin.kernel.governed_configuration_mutations import (
            SQLiteGovernedConfigurationCommandStore,
        )
        from yuvin.kernel.product_control_plane import (
            SQLiteProductControlPlaneStore,
        )
        from yuvin.kernel.action_descriptor_store import (
            SQLiteActionDescriptorStore,
        )
        from yuvin.kernel.action_proposal_intake import (
            SQLiteProposalIntakeStore,
        )
        from yuvin.kernel.action_governance_context import (
            SQLiteGovernanceActionBindingStore,
        )
        from yuvin.kernel.action_trusted_evidence_sources import (
            SQLiteTrustedEvidenceSourceResolver,
        )
        from yuvin.kernel.action_proof_holds import SQLiteProofHoldStore
        from yuvin.kernel.action_closure_runtime import (
            SQLiteClosureEvidenceStore,
            SQLiteRecoveryCaseStore,
        )
        from yuvin.kernel.consequence_assurance_profiles import (
            SQLiteConsequenceAssuranceProfileStore,
        )

        database_path = Path(path).expanduser().resolve()
        action_store = SQLiteActionStateStore(database_path)
        return cls(
            backend_id="sqlite",
            transaction_domain_id=f"sqlite:{database_path}",
            action_store=action_store,
            authority_store=SQLiteActionAuthorityStore(database_path),
            artifact_registry=SQLiteActionArtifactRegistry(database_path),
            command_journal=SQLiteActionCommandJournal(database_path),
            command_work_queue=SQLiteActionCommandWorkQueue(database_path),
            transition_outbox=SQLiteActionTransitionOutbox(database_path),
            event_inbox=SQLiteActionEventInbox(database_path),
            dispatch_replay_store=SQLiteDispatchReplayStore(database_path),
            connector_connection_store=SQLiteConnectionBindingStore(
                database_path
            ),
            process_lease_store=None,
            internal_outbox_consumer=None,
            dead_letter_intervention_store=None,
            product_trust_registry=SQLiteProductTrustRegistry(
                database_path,
                allow_direct_activation=allow_direct_product_trust_activation,
            ),
            product_control_store=SQLiteProductControlPlaneStore(database_path),
            governed_configuration_command_store=(
                SQLiteGovernedConfigurationCommandStore(database_path)
            ),
            action_descriptor_store=SQLiteActionDescriptorStore(database_path),
            proposal_intake_store=SQLiteProposalIntakeStore(database_path),
            governance_action_binding_store=SQLiteGovernanceActionBindingStore(
                database_path
            ),
            trusted_evidence_source_resolver=SQLiteTrustedEvidenceSourceResolver(
                database_path
            ),
            proof_hold_store=SQLiteProofHoldStore(database_path),
            closure_evidence_store=SQLiteClosureEvidenceStore(database_path),
            recovery_case_store=SQLiteRecoveryCaseStore(database_path),
            consequence_assurance_profile_store=(
                SQLiteConsequenceAssuranceProfileStore(database_path)
            ),
        )

    @classmethod
    def postgresql(
        cls,
        dsn: str,
        *,
        schema: str = "yuvin",
        allow_direct_product_trust_activation: bool = False,
    ) -> "YuvinPersistenceBundle":
        from yuvin.kernel.postgresql_action_authority_store import (
            PostgreSQLActionAuthorityStore,
        )
        from yuvin.kernel.postgresql_action_command_work import (
            PostgreSQLActionCommandWorkQueue,
        )
        from yuvin.kernel.postgresql_action_state_store import (
            PostgreSQLActionStateStore,
        )
        from yuvin.kernel.postgresql_product_trust_store import (
            PostgreSQLProductTrustRegistry,
        )
        from yuvin.kernel.postgresql_support_stores import (
            PostgreSQLActionArtifactRegistry,
            PostgreSQLActionCommandJournal,
            PostgreSQLActionTransitionOutbox,
        )
        from yuvin.kernel.postgresql_governed_configuration_store import (
            PostgreSQLGovernedConfigurationCommandStore,
            PostgreSQLProductControlPlaneStore,
        )
        from yuvin.kernel.action_event_inbox import (
            PostgreSQLActionEventInbox,
        )
        from yuvin.kernel.connector_worker import (
            PostgreSQLDispatchReplayStore,
        )
        from yuvin.kernel.postgresql_connector_authority_store import (
            PostgreSQLConnectionBindingStore,
        )
        from yuvin.kernel.postgresql_multi_instance_runtime import (
            PostgreSQLDeadLetterInterventionStore,
            PostgreSQLInternalOutboxConsumer,
            PostgreSQLProcessLeaseStore,
        )
        from yuvin.kernel.postgresql_control_evidence_stores import (
            PostgreSQLActionDescriptorStore,
            PostgreSQLClosureEvidenceStore,
            PostgreSQLGovernanceActionBindingStore,
            PostgreSQLProofHoldStore,
            PostgreSQLRecoveryCaseStore,
            PostgreSQLTrustedEvidenceSourceResolver,
        )
        from yuvin.kernel.postgresql_proposal_intake_store import (
            PostgreSQLProposalIntakeStore,
        )
        from yuvin.kernel.postgresql_consequence_assurance_profiles import (
            PostgreSQLConsequenceAssuranceProfileStore,
        )

        action_store = PostgreSQLActionStateStore(dsn, schema=schema)
        product_control_store = PostgreSQLProductControlPlaneStore(action_store)
        action_descriptor_store = PostgreSQLActionDescriptorStore(action_store)
        return cls(
            backend_id="postgresql",
            transaction_domain_id=f"postgresql:{action_store.schema}",
            action_store=action_store,
            authority_store=PostgreSQLActionAuthorityStore(action_store),
            artifact_registry=PostgreSQLActionArtifactRegistry(action_store),
            command_journal=PostgreSQLActionCommandJournal(action_store),
            command_work_queue=PostgreSQLActionCommandWorkQueue(action_store),
            transition_outbox=PostgreSQLActionTransitionOutbox(action_store),
            event_inbox=PostgreSQLActionEventInbox(action_store),
            dispatch_replay_store=PostgreSQLDispatchReplayStore(action_store),
            connector_connection_store=PostgreSQLConnectionBindingStore(
                action_store
            ),
            process_lease_store=PostgreSQLProcessLeaseStore(action_store),
            internal_outbox_consumer=PostgreSQLInternalOutboxConsumer(
                action_store
            ),
            dead_letter_intervention_store=(
                PostgreSQLDeadLetterInterventionStore(action_store)
            ),
            product_trust_registry=PostgreSQLProductTrustRegistry(
                action_store,
                allow_direct_activation=allow_direct_product_trust_activation,
            ),
            product_control_store=product_control_store,
            governed_configuration_command_store=(
                PostgreSQLGovernedConfigurationCommandStore(action_store)
            ),
            action_descriptor_store=action_descriptor_store,
            proposal_intake_store=PostgreSQLProposalIntakeStore(action_store),
            governance_action_binding_store=(
                PostgreSQLGovernanceActionBindingStore(action_store)
            ),
            trusted_evidence_source_resolver=(
                PostgreSQLTrustedEvidenceSourceResolver(action_store)
            ),
            proof_hold_store=PostgreSQLProofHoldStore(action_store),
            closure_evidence_store=PostgreSQLClosureEvidenceStore(action_store),
            recovery_case_store=PostgreSQLRecoveryCaseStore(action_store),
            consequence_assurance_profile_store=(
                PostgreSQLConsequenceAssuranceProfileStore(action_store)
            ),
        )

    def build_constitution_store(
        self,
        *,
        trusted_deployment_keys: dict[str, bytes],
    ) -> Any:
        if self.backend_id == "postgresql":
            from yuvin.kernel.postgresql_governed_configuration_store import (
                PostgreSQLTenantGovernanceConstitutionStore,
            )

            return PostgreSQLTenantGovernanceConstitutionStore(
                self.action_store,
                trusted_deployment_keys=trusted_deployment_keys,
            )
        from yuvin.kernel.governed_configuration_mutations import (
            SQLiteTenantGovernanceConstitutionStore,
        )

        return SQLiteTenantGovernanceConstitutionStore(
            self.action_store.path,
            trusted_deployment_keys=trusted_deployment_keys,
        )

    def build_connector_qualification_registry(
        self,
        *,
        trusted_issuer_keys: dict[str, bytes],
        trusted_executor_keys: dict[str, bytes] | None = None,
        trusted_validator_keys: dict[str, bytes] | None = None,
        evidence_resolver: Any | None = None,
        activation_context_resolver: Any | None = None,
    ) -> Any:
        if self.backend_id == "postgresql":
            from yuvin.kernel.postgresql_connector_authority_store import (
                PostgreSQLConnectorActionQualificationRegistry,
            )

            return PostgreSQLConnectorActionQualificationRegistry(
                self.action_store,
                trusted_issuer_keys=trusted_issuer_keys,
                trusted_executor_keys=trusted_executor_keys,
                trusted_validator_keys=trusted_validator_keys,
                evidence_resolver=evidence_resolver,
                activation_context_resolver=activation_context_resolver,
            )
        from yuvin.kernel.connector_consequence_profiles import (
            SQLiteConnectorActionQualificationRegistry,
        )

        return SQLiteConnectorActionQualificationRegistry(
            self.action_store.path,
            trusted_issuer_keys=trusted_issuer_keys,
            trusted_executor_keys=trusted_executor_keys,
            trusted_validator_keys=trusted_validator_keys,
            evidence_resolver=evidence_resolver,
            activation_context_resolver=activation_context_resolver,
        )

    def close(self) -> None:
        close = getattr(self.action_store, "close", None)
        if callable(close):
            close()


__all__ = ["YuvinPersistenceBundle"]
