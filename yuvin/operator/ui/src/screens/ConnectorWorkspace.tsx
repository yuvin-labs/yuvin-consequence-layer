import { Link, useParams } from "../app/router";
import { getConsole } from "../api/client";
import { pollInterval, usePoll } from "../app/usePoll";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { StatusChip } from "../components/StatusChip";

type ConnectorGroup = {
  group_id: string;
  label: string;
  action_count: number;
};

type ConnectorConnection = {
  credential_authority: string;
  credential_value_exposed: boolean;
  active_bundle: boolean;
  active_bundle_release_hash: string;
  environment_id: string;
};

type ConnectorWebhook = {
  supported: boolean;
  reason?: string;
  ingress_path?: string;
  signature_verified?: boolean;
  durable_before_acknowledgement?: boolean;
  business_effect_count?: number;
  binding_authority?: string;
};

type ConnectorSummary = {
  connector_id: string;
  display_name: string;
  provider: string;
  category: string;
  summary: string;
  mode: string;
  status: string;
  risk_tier: string;
  action_count: number;
  externally_qualified_action_count: number;
  external_campaign_action_count: number;
  full_matrix_qualified_action_count: number;
  required_matrix_dimension_count: number;
  external_sandbox_functional_action_count: number;
  implementation_verified_action_count: number;
  action_groups: ConnectorGroup[];
  external_blockers: string[];
  connection: ConnectorConnection;
  webhook: ConnectorWebhook;
  descriptor_hash: string;
};

type ConnectorAction = {
  action_type: string;
  group_id: string;
  risk_tier: string;
  approval_required: boolean;
  effect_bearing: boolean;
  readback_required: boolean;
  qualification_status: string;
  external_campaign_observed: boolean;
  required_matrix_dimensions: string[];
  matrix_passed_dimension_count: number;
  full_matrix_qualified: boolean;
  runtime_authority_status: string;
  connector_release_id: string;
  evidence_requirement_ids: string[];
  contract_hash: string;
};

type ConnectorDocument = {
  title: string;
  path: string;
};

type ConnectorDetail = ConnectorSummary & {
  schema_version: string;
  actions: ConnectorAction[];
  qualification: Record<string, string | number | boolean>;
  documentation: ConnectorDocument[];
  console_capabilities: string[];
  manifest_hash: string;
};

type ConnectorListPayload = {
  built_in_connectors: ConnectorSummary[];
  active_connector_bundles: unknown[];
  durable_authority_configured: boolean;
  environment: string;
};

type ConnectorDetailPayload = {
  built_in_connector: ConnectorDetail;
  active_connector_bundle: unknown | null;
  environment: string;
};

export function ConnectorWorkspace() {
  const { connectorId } = useParams<{ connectorId?: string }>();
  if (connectorId) return <ConnectorDetailView connectorId={connectorId} />;
  return <ConnectorListView />;
}

function ConnectorListView() {
  const query = usePoll<ConnectorListPayload>(
    () => getConsole<ConnectorListPayload>("/api/v2/connectors"),
    pollInterval(30000),
  );

  return (
    <div className="product-stack">
      <header className="product-page-header">
        <h1 id="connector-workspace-title">Connectors</h1>
      </header>
      {query.error ? (
        <ErrorState error={query.error} />
      ) : query.data ? (
        <>
          <section className="connector-assurance-strip" aria-label="Connector assurance boundary">
            <AssuranceItem label="Credential custody" value="Server managed" />
            <AssuranceItem
              label="Durable authority"
              value={query.data.durable_authority_configured ? "Configured" : "Not configured"}
              tone={query.data.durable_authority_configured ? "good" : "warn"}
            />
            <AssuranceItem label="Environment" value={query.data.environment} />
            <AssuranceItem label="Completion rule" value="Readback VERIFIED" />
          </section>
          <section className="product-panel connector-directory" aria-labelledby="connector-directory-title">
            <div className="product-panel-heading">
              <h2 id="connector-directory-title">Built-in connectors</h2>
              <span className="product-marker">{query.data.built_in_connectors.length} packages</span>
            </div>
            {query.data.built_in_connectors.length ? (
              <div className="connector-provider-list">
                {query.data.built_in_connectors.map((connector) => (
                  <ConnectorProviderRow key={connector.connector_id} connector={connector} />
                ))}
              </div>
            ) : (
              <EmptyState
                title="No built-in connectors"
                body="Connector packages appear here only after their manifest matches the runtime contract registry."
              />
            )}
          </section>
        </>
      ) : (
        <div className="product-skeleton" role="status">Loading connector packages…</div>
      )}
    </div>
  );
}

function ConnectorProviderRow({ connector }: { connector: ConnectorSummary }) {
  const percentage = connector.action_count
    ? Math.round((connector.full_matrix_qualified_action_count / connector.action_count) * 100)
    : 0;
  return (
    <article className="connector-provider-row">
      <div className={`connector-provider-mark connector-provider-mark-${connector.connector_id}`} aria-hidden="true">
        {connector.display_name.slice(0, 2)}
      </div>
      <div className="connector-provider-main">
        <div className="connector-provider-heading">
          <div>
            <h3>{connector.display_name}</h3>
            <p>{connector.summary}</p>
          </div>
          <StatusChip
            status={connector.status === "qualified" ? "ready" : "attention"}
            label={connector.status.replace(/_/g, " ")}
          />
        </div>
        <div className="connector-qualification-line">
          <div className="connector-progress-track" aria-hidden="true">
            <span style={{ width: `${percentage}%` }} />
          </div>
          <span>
            {connector.full_matrix_qualified_action_count} of {connector.action_count} actions pass the full matrix
          </span>
        </div>
        <div className="connector-provider-facts">
          <span>{connector.external_campaign_action_count} externally exercised</span>
          <span>{connector.action_groups.length} action groups</span>
          <span>{connector.mode.replace(/_/g, " ")}</span>
          <span>{connector.connection.active_bundle ? "active bundle bound" : "no active bundle"}</span>
          <span>{connector.external_blockers.length} open external blockers</span>
        </div>
      </div>
      <Link className="connector-inspect-link" to={`/integrations/${connector.connector_id}`}>
        Inspect {connector.display_name}
        <span aria-hidden="true">→</span>
      </Link>
    </article>
  );
}

function ConnectorDetailView({ connectorId }: { connectorId: string }) {
  const query = usePoll<ConnectorDetailPayload>(
    () => getConsole<ConnectorDetailPayload>(`/api/v2/connectors/${encodeURIComponent(connectorId)}`),
    pollInterval(30000),
  );

  if (query.error) {
    return (
      <div className="product-stack">
        <Link className="connector-back-link" to="/integrations">← All connectors</Link>
        <ErrorState error={query.error} />
      </div>
    );
  }
  if (!query.data) {
    return <div className="product-skeleton" role="status">Loading connector contract…</div>;
  }
  const connector = query.data.built_in_connector;
  const groupedActions = connector.action_groups.map((group) => ({
    ...group,
    actions: connector.actions.filter((action) => action.group_id === group.group_id),
  }));

  return (
    <div className="product-stack">
      <Link className="connector-back-link" to="/integrations">← All connectors</Link>
      <section className="connector-detail-hero" aria-labelledby="connector-detail-title">
        <div className={`connector-provider-mark connector-provider-mark-${connector.connector_id}`} aria-hidden="true">
          {connector.display_name.slice(0, 2)}
        </div>
        <div className="connector-detail-heading">
          <h1 id="connector-detail-title">{connector.display_name}</h1>
          <div className="connector-detail-tags">
            <StatusChip
              status={connector.status === "qualified" ? "ready" : "attention"}
              label={connector.status.replace(/_/g, " ")}
            />
            <span className="product-marker">{connector.mode.replace(/_/g, " ")}</span>
            <span className="product-marker">risk {connector.risk_tier}</span>
          </div>
        </div>
        <Link className="connector-primary-link" to="/action-cases">Open action cases</Link>
      </section>

      <section className="product-metrics" aria-label={`${connector.display_name} connector metrics`}>
        <ConnectorMetric label="Implemented actions" value={connector.action_count} />
        <ConnectorMetric label="Full matrix qualified" value={connector.full_matrix_qualified_action_count} />
        <ConnectorMetric label="Externally exercised" value={connector.external_campaign_action_count} />
        <ConnectorMetric label="Sandbox functional proof" value={connector.external_sandbox_functional_action_count} />
        <ConnectorMetric label="Implementation-only" value={connector.implementation_verified_action_count} tone="warn" />
        <ConnectorMetric label="Action groups" value={connector.action_groups.length} />
      </section>

      <div className="connector-detail-grid">
        <section className="product-panel" aria-labelledby="connector-authority-title">
          <div className="product-panel-heading">
            <h2 id="connector-authority-title">Connection authority</h2>
            <StatusChip
              status={connector.connection.active_bundle ? "ready" : "attention"}
              label={connector.connection.active_bundle ? "bundle active" : "not bound"}
            />
          </div>
          <dl className="connector-definition-list">
            <DefinitionRow label="Credential custody" value={connector.connection.credential_authority.replace(/_/g, " ")} />
            <DefinitionRow label="Credential exposed to browser" value={connector.connection.credential_value_exposed ? "yes" : "no"} />
            <DefinitionRow label="Environment" value={connector.connection.environment_id || query.data.environment} />
            <DefinitionRow label="Release binding" value={connector.connection.active_bundle_release_hash || "No active bundle release"} mono />
          </dl>
        </section>
        <section className="product-panel" aria-labelledby="connector-webhook-title">
          <div className="product-panel-heading">
            <h2 id="connector-webhook-title">Webhook posture</h2>
            <StatusChip status={connector.webhook.supported ? "ready" : "recorded"} label={connector.webhook.supported ? "supported" : "not claimed"} />
          </div>
          {connector.webhook.supported ? (
            <dl className="connector-definition-list">
              <DefinitionRow label="Ingress" value={connector.webhook.ingress_path || "configured at runtime"} mono />
              <DefinitionRow label="Signature verification" value={connector.webhook.signature_verified ? "required" : "not required"} />
              <DefinitionRow label="Durable before acknowledgement" value={connector.webhook.durable_before_acknowledgement ? "yes" : "no"} />
              <DefinitionRow label="Business effects from ingress" value={String(connector.webhook.business_effect_count ?? 0)} />
            </dl>
          ) : (
            <p className="connector-panel-copy">{connector.webhook.reason || "No webhook ingress is claimed by this package."}</p>
          )}
        </section>
      </div>

      <section className="product-panel" aria-labelledby="connector-actions-title">
        <div className="product-panel-heading">
          <h2 id="connector-actions-title">Governed action catalog</h2>
          <span className="product-marker">{connector.action_count} exact actions</span>
        </div>
        <div className="connector-action-groups">
          {groupedActions.map((group) => (
            <details
              className="connector-action-group"
              key={group.group_id}
              open={group.group_id === groupedActions[0]?.group_id}
            >
              <summary>
                <span>
                  <strong>{group.label}</strong>
                  <small>{group.action_count} actions</small>
                </span>
                <span aria-hidden="true">+</span>
              </summary>
              <div className="product-table-wrap">
                <table className="product-table connector-action-table">
                  <thead>
                    <tr>
                      <th>Action contract</th>
                      <th>Risk</th>
                      <th>Approval</th>
                      <th>Readback</th>
                      <th>Qualification</th>
                    </tr>
                  </thead>
                  <tbody>
                    {group.actions.map((action) => (
                      <tr key={action.action_type}>
                        <td>
                          <strong className="mono">{action.action_type}</strong>
                          <span>{action.evidence_requirement_ids.length} evidence requirements</span>
                        </td>
                        <td>{action.risk_tier}</td>
                        <td>{action.approval_required ? "required" : "policy dependent"}</td>
                        <td>{action.readback_required ? "required" : "not required"}</td>
                        <td>
                          <StatusChip
                            status={action.full_matrix_qualified ? "ready" : "blocked"}
                            label={action.qualification_status.replace(/_/g, " ")}
                          />
                          <span>
                            {action.matrix_passed_dimension_count} of {action.required_matrix_dimensions.length} safety dimensions
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </details>
          ))}
        </div>
      </section>

      <div className="connector-detail-grid connector-detail-grid-bottom">
        <section className="product-panel" aria-labelledby="connector-blockers-title">
          <div className="product-panel-heading">
            <h2 id="connector-blockers-title">External qualification blockers</h2>
            <span className="product-marker">{connector.external_blockers.length} open</span>
          </div>
          <ul className="connector-blocker-list">
            {connector.external_blockers.map((blocker) => (
              <li key={blocker}>
                <span aria-hidden="true">!</span>
                <p>{blocker}</p>
              </li>
            ))}
          </ul>
        </section>
        <section className="product-panel" aria-labelledby="connector-docs-title">
          <div className="product-panel-heading">
            <h2 id="connector-docs-title">Package documentation</h2>
            <span className="product-marker">{connector.documentation.length} documents</span>
          </div>
          <ul className="connector-document-list">
            {connector.documentation.map((document) => (
              <li key={document.path}>
                <strong>{document.title}</strong>
                <span className="mono">{document.path}</span>
              </li>
            ))}
          </ul>
        </section>
      </div>
    </div>
  );
}

function AssuranceItem({ label, value, tone = "plain" }: { label: string; value: string; tone?: "plain" | "good" | "warn" }) {
  return (
    <div className={`connector-assurance-item connector-assurance-item-${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}

function ConnectorMetric({ label, value, tone = "plain" }: { label: string; value: number; tone?: "plain" | "warn" }) {
  return (
    <article className={`product-metric connector-metric-${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
    </article>
  );
}

function DefinitionRow({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) {
  return (
    <div>
      <dt>{label}</dt>
      <dd className={mono ? "mono" : undefined}>{value}</dd>
    </div>
  );
}
