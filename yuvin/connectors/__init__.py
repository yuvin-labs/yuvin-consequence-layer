"""Public connector broker exports."""
from __future__ import annotations

from yuvin.kernel.connector_definition_v2 import (
    CONNECTOR_COMPILED_SCHEMA_VERSION,
    CONNECTOR_DEFINITION_SCHEMA_VERSION,
    CONNECTOR_SEMANTIC_DIFF_SCHEMA_VERSION,
    CompiledConnectorDefinitionV2,
    ConnectorActionDefinitionV2,
    ConnectorAuthSchemeV2,
    ConnectorDefinitionV2,
    ConnectorSemanticDiffV1,
    SemanticDifferenceV1,
    compile_connector_definition,
    load_connector_definition,
    semantic_diff_snapshots,
)
from yuvin.kernel.connector_connections import (
    ConnectionBindingV1,
    ConnectorCredentialBroker,
    ConnectorSecretProvider,
    ConnectorSecretRefV1,
    CredentialLeaseV1,
    EncryptedDeveloperSecretProvider,
    SQLiteConnectionBindingStore,
)
from yuvin.kernel.connector_path_inventory import (
    ConnectorPathInventoryV1,
    ConnectorPathRecordV1,
    discover_external_call_paths,
    load_connector_path_inventory,
    scan_unclassified_external_call_paths,
)
from yuvin.kernel.connector_oauth_v2 import (
    OAuthAuthorizationStartV1,
    OAuthCompletionV1,
    OAuthPkceCoordinator,
    OAuthTokenExchangeRequestV1,
    OAuthTransactionV1,
    SQLiteOAuthTransactionStore,
)
from yuvin.kernel.connector_provider_auth import (
    DynamicProviderCredentialV1,
    GitHubAppJwtV1,
    GitHubInstallationTokenMinter,
    mint_github_app_jwt,
)
from yuvin.kernel.connector_reference_adapters_v2 import (
    ProviderMutationObservationV1,
    SourceReadObservationV2,
)
from yuvin.kernel.connector_consequence_profiles import (
    QUALIFICATION_MATRIX_DIMENSIONS,
    ConnectorActionQualificationV1,
    ConnectorQualificationCaseEvidenceV1,
    ConnectorQualificationMatrixV1,
    ConsequenceProfileV1,
)
from yuvin.connectors.stripe.webhook_ingress_v2 import (
    SQLiteStripeWebhookIngressV2,
    StripeWebhookIngressReceiptV2,
)
from yuvin.kernel.connector_worker import (
    CanonicalWorkerExecutorBridge,
    DispatchCapabilityAuthority,
    DispatchCapabilityV1,
    LocalConnectorWorker,
    PreparedDispatchGrantV1,
    SQLiteDispatchReplayStore,
)
from yuvin.kernel.connector_transport import (
    ConnectorNetworkPolicyV1,
    HardenedConnectorTransport,
    HardenedHttpRequestV1,
    HardenedHttpResponseV1,
    RawHttpResponseV1,
    classify_http_outcome,
    resolve_public_addresses,
)


SUPPORTED_CONNECTOR_IDS = ("github", "stripe")
def supported_connector_ids() -> tuple[str, str]:
    return SUPPORTED_CONNECTOR_IDS


def require_supported_connector_id(connector_id: str) -> str:
    selected = str(connector_id or "").strip()
    if selected not in SUPPORTED_CONNECTOR_IDS:
        raise ValueError(f"unsupported Consequence Layer connector: {connector_id}")
    return selected


__all__ = [
    "QUALIFICATION_MATRIX_DIMENSIONS",
    "ConnectorActionQualificationV1",
    "ConnectorQualificationCaseEvidenceV1",
    "ConnectorQualificationMatrixV1",
    "ConsequenceProfileV1",
    "ConnectorActionDefinitionV2",
    "ConnectorAuthSchemeV2",
    "CanonicalWorkerExecutorBridge",
    "ConnectionBindingV1",
    "ConnectorCredentialBroker",
    "ConnectorDefinitionV2",
    "ConnectorNetworkPolicyV1",
    "ConnectorPathInventoryV1",
    "ConnectorPathRecordV1",
    "ConnectorSecretProvider",
    "ConnectorSecretRefV1",
    "ConnectorSemanticDiffV1",
    "CompiledConnectorDefinitionV2",
    "CONNECTOR_COMPILED_SCHEMA_VERSION",
    "CONNECTOR_DEFINITION_SCHEMA_VERSION",
    "CONNECTOR_SEMANTIC_DIFF_SCHEMA_VERSION",
    "CredentialLeaseV1",
    "DispatchCapabilityAuthority",
    "DispatchCapabilityV1",
    "DynamicProviderCredentialV1",
    "EncryptedDeveloperSecretProvider",
    "GitHubAppJwtV1",
    "GitHubInstallationTokenMinter",
    "HardenedConnectorTransport",
    "HardenedHttpRequestV1",
    "HardenedHttpResponseV1",
    "LocalConnectorWorker",
    "OAuthAuthorizationStartV1",
    "OAuthCompletionV1",
    "OAuthPkceCoordinator",
    "OAuthTokenExchangeRequestV1",
    "OAuthTransactionV1",
    "PreparedDispatchGrantV1",
    "ProviderMutationObservationV1",
    "RawHttpResponseV1",
    "SemanticDifferenceV1",
    "SourceReadObservationV2",
    "SQLiteConnectionBindingStore",
    "SQLiteDispatchReplayStore",
    "SQLiteOAuthTransactionStore",
    "SQLiteStripeWebhookIngressV2",
    "StripeWebhookIngressReceiptV2",
    "compile_connector_definition",
    "classify_http_outcome",
    "discover_external_call_paths",
    "load_connector_definition",
    "load_connector_path_inventory",
    "mint_github_app_jwt",
    "scan_unclassified_external_call_paths",
    "resolve_public_addresses",
    "semantic_diff_snapshots",
    "SUPPORTED_CONNECTOR_IDS",
    "require_supported_connector_id",
    "supported_connector_ids",
]
