import { Link } from "../app/router";
import { getConsole, type ConsoleApiError } from "../api/client";
import { ActionStateBadge } from "../components/ActionStateBadge";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { StatusChip } from "../components/StatusChip";
import { pollInterval, usePoll } from "../app/usePoll";
import {
  ActionCasesSection as ActiveActionCasesSection,
  type ActionCasePayload as ActiveActionCasePayload,
} from "./ActionCasesSection";

type HomePayload = {
  posture: { status: string; plain_reason: string; kernel_success_rule: string };
  metrics: {
    action_case_count: number;
    verified_action_case_count: number;
    intervention_count: number;
    false_success_projection_count: number;
    activation_allowed_workflow_pack_count: number;
    blocked_workflow_pack_count: number;
  };
  readiness: { status: string; blocking_node_count: number; reason_codes: string[] };
};

type Intervention = {
  intervention_id: string;
  action_id: string;
  intervention_type: string;
  priority: string;
  next_safe_step: string;
  action_case: {
    headline: string;
    business_status: string;
    status_label: string;
    canonical: { state: string; state_version: number };
    safe_command_controls: { command: string; requires_expected_state: string; requires_expected_state_version: number }[];
  };
};

type WorkQueuePayload = {
  tenant_id?: string;
  intervention_cases: Intervention[];
  plain_reason: string;
  empty_state?: {
    empty: boolean;
    title: string;
    plain_reason: string;
  };
};

type WorkflowPack = {
  pack_id?: string;
  workflow_id?: string;
  title?: string;
  display_name?: string;
  domain?: string;
  qualification_tier?: string;
  activation_status?: string;
  activation_allowed?: boolean;
  reason_codes?: string[];
  pack_hash?: string;
};

type WorkflowPackPayload = {
  workflow_packs: WorkflowPack[];
  activation_allowed_count: number;
  blocked_pack_count: number;
};

type SafetyCaseNode = {
  node_id: string;
  title: string;
  node_type: string;
  status: string;
  remediation: string;
  reason_codes: string[];
};

type SafetyCase = {
  safety_case_id: string;
  workflow_pack_id: string;
  status: string;
  activation_allowed: boolean;
  nodes: SafetyCaseNode[];
};

type SafetyCasePayload = {
  safety_cases: SafetyCase[];
  readiness: { status: string; plain_reason: string; blocking_node_count: number };
};

type ReadinessPayload = {
  readiness: {
    ready: boolean;
    blocking_node_ids: string[];
    nodes: { node_id: string; status: string; remediation: string; reason_codes: string[] }[];
    local_scope_only: boolean;
  };
};

type ReleasePayload = {
  release_qualification: {
    local_productization_complete: boolean;
    production_certification_complete: boolean;
    supported_scope: string;
    unsupported_scope: string;
    external_blockers: string[];
    qualification_hash?: string;
  };
};

type SdkPayload = {
  sdk_conformance: {
    python_proposal_sdk?: string;
    http_proposal_endpoint?: string;
    api_v2_command_envelope?: string;
    writer_capability_exposed_to_agent?: boolean;
    external_samples_import_internal_kernel?: boolean;
    conformance_hash?: string;
  };
};

type IdentityPayload = {
  production_mode_requires_configured_provider: boolean;
  browser_header_authority_allowed: boolean;
  identity_providers: unknown[];
};

type WorkerPayload = {
  required_workers: string[];
  missing_workers: string[];
  local_sqlite_worker_protocol_supported: boolean;
  postgres_topology_supported: boolean;
};

type GuardrailsPayload = {
  policies: { policy_id: string; status?: string; reason_codes?: string[] }[];
  active_policies: { record_id?: string; revision_id?: string; content_hash?: string }[];
  policy_engine: string;
  llm_policy_authoring: string;
};

type IntegrationsPayload = {
  connector_bundles: { connector_id: string; status?: string; qualification_tier?: string; reason_codes?: string[] }[];
  evidence_sources: { evidence_source_id: string; status?: string; reason_codes?: string[] }[];
  outcome_verifications: { outcome_verification_id: string; status?: string; reason_codes?: string[] }[];
};

type OperationsPayload = {
  runtime_posture: string;
  mandatory_drills: string[];
  product_control_readiness: { ready?: boolean; blocking_node_ids?: string[] };
  plain_reason: string;
};

type PassportOperationsPayload = {
  status_counts: Record<string, number>;
  oldest_pending: { created_at: string; age_seconds: number | null };
  envelope_count: number;
  retry_count: number;
  intervention_count: number;
  reason_code_counts: Record<string, number>;
  alerts: string[];
  assurance: { level: string; managed: boolean };
  action_transitioned: boolean;
  executed: boolean;
};

type AuditPayload = {
  route_inventory_hash: string;
  unclassified_route_count: number;
  duplicate_route_count: number;
  audit_export_secret_policy: string;
};

type Focus =
  | "home"
  | "work_queue"
  | "workflow_packs"
  | "safety_cases"
  | "action_cases"
  | "guardrails"
  | "integrations"
  | "operations"
  | "audit"
  | "readiness"
  | "release"
  | "developer";

type ProductQuery<T> = {
  data: T | null;
  asOf: string;
  error: ConsoleApiError | null;
  refresh: () => void;
};

export function ConsoleNext({ focus = "home" }: { focus?: Focus }) {
  const needs = (target: Exclude<Focus, "home">) => focus === "home" || focus === target;
  const home = usePoll<HomePayload>(() => getConsole<HomePayload>("/api/v2/home"), pollInterval(10000));
  const workQueue = usePoll<WorkQueuePayload>(
    () => getConsole<WorkQueuePayload>("/api/v2/work-queue"),
    pollInterval(10000),
    { enabled: needs("work_queue") },
  );
  const packs = usePoll<WorkflowPackPayload>(
    () => getConsole<WorkflowPackPayload>("/api/v2/workflow-packs"),
    pollInterval(30000),
    { enabled: needs("workflow_packs") },
  );
  const safety = usePoll<SafetyCasePayload>(
    () => getConsole<SafetyCasePayload>("/api/v2/safety-cases"),
    pollInterval(30000),
    { enabled: needs("safety_cases") },
  );
  const actionCases = usePoll<ActiveActionCasePayload>(
    () => getConsole<ActiveActionCasePayload>("/api/v2/action-cases"),
    pollInterval(10000),
    { enabled: needs("action_cases") },
  );
  const guardrails = usePoll<GuardrailsPayload>(
    () => getConsole<GuardrailsPayload>("/api/v2/guardrails"),
    pollInterval(30000),
    { enabled: needs("guardrails") },
  );
  const integrations = usePoll<IntegrationsPayload>(
    () => getConsole<IntegrationsPayload>("/api/v2/integrations"),
    pollInterval(30000),
    { enabled: needs("integrations") },
  );
  const operations = usePoll<OperationsPayload>(
    () => getConsole<OperationsPayload>("/api/v2/operations"),
    pollInterval(30000),
    { enabled: needs("operations") },
  );
  const passportOperations = usePoll<PassportOperationsPayload>(
    () => getConsole<PassportOperationsPayload>("/api/v2/consequence-passports/operations"),
    pollInterval(30000),
    { enabled: focus === "operations" },
  );
  const audit = usePoll<AuditPayload>(
    () => getConsole<AuditPayload>("/api/v2/audit"),
    pollInterval(30000),
    { enabled: needs("audit") },
  );
  const readiness = usePoll<ReadinessPayload>(
    () => getConsole<ReadinessPayload>("/api/v2/readiness"),
    pollInterval(30000),
    { enabled: needs("readiness") },
  );
  const release = usePoll<ReleasePayload>(
    () => getConsole<ReleasePayload>("/api/v2/release-qualification"),
    pollInterval(30000),
    { enabled: needs("release") || needs("audit") },
  );
  const sdk = usePoll<SdkPayload>(
    () => getConsole<SdkPayload>("/api/v2/sdk"),
    pollInterval(30000),
    { enabled: needs("developer") },
  );
  const identity = usePoll<IdentityPayload>(
    () => getConsole<IdentityPayload>("/api/v2/identity"),
    pollInterval(30000),
    { enabled: needs("readiness") },
  );
  const workers = usePoll<WorkerPayload>(
    () => getConsole<WorkerPayload>("/api/v2/workers"),
    pollInterval(30000),
    { enabled: needs("readiness") },
  );

  const h = home.data;

  return (
    <div className="product-stack">
      {focus === "home" ? <ConsolePageHeader status={h?.posture.status || (home.error ? "degraded" : undefined)} /> : null}
      {focus === "home" ? (
        h ? (
          <section className="product-metrics" aria-label="Product posture metrics">
            <Metric label="Action cases" value={h.metrics.action_case_count} />
            <Metric label="Verified outcomes" value={h.metrics.verified_action_case_count} />
            <Metric label="Interventions" value={h.metrics.intervention_count} tone={h.metrics.intervention_count ? "warn" : "plain"} />
            <Metric label="False success projections" value={h.metrics.false_success_projection_count} tone="bad" />
          </section>
        ) : home.error ? (
          <ErrorState error={home.error} />
        ) : (
          <div className="product-skeleton" role="status">Loading overview...</div>
        )
      ) : null}

      {needs("work_queue") && (
        <PanelQueryState title="Work queue" link="/work-queue" query={workQueue}>
          {(queue) => <WorkQueueSection queue={queue} />}
        </PanelQueryState>
      )}
      {needs("action_cases") && (
        <PanelQueryState title="Action cases" link="/action-cases" query={actionCases}>
          {(payload) => (
            <ActiveActionCasesSection
              payload={payload}
              onChanged={actionCases.refresh}
            />
          )}
        </PanelQueryState>
      )}
      {needs("workflow_packs") && (
        <PanelQueryState title="Workflow packs" link="/workflow-packs" query={packs}>
          {(workflowPacks) => <WorkflowPackSection packs={workflowPacks.workflow_packs} />}
        </PanelQueryState>
      )}
      {needs("guardrails") && (
        <PanelQueryState title="Guardrails" link="/guardrails" query={guardrails}>
          {(guardrailData) => <GuardrailsSection guardrails={guardrailData} />}
        </PanelQueryState>
      )}
      {needs("integrations") && (
        <PanelQueryState title="Integrations" link="/integrations" query={integrations}>
          {(integrationData) => <IntegrationsSection integrations={integrationData} />}
        </PanelQueryState>
      )}
      {needs("safety_cases") && (
        <PanelQueryState title="Safety cases" link="/safety-cases" query={safety}>
          {(safetyCases) => <SafetyCaseSection safetyCases={safetyCases.safety_cases} />}
        </PanelQueryState>
      )}
      {needs("readiness") && (
        <CombinedPanelQueryState
          title="Readiness"
          link="/readiness"
          queries={[readiness, identity, workers]}
          loadingLabel="Loading readiness, identity, and worker state..."
        >
          {() => (
            <ReadinessSection
              readiness={readiness.data!.readiness}
              identity={identity.data!}
              workers={workers.data!}
            />
          )}
        </CombinedPanelQueryState>
      )}
      {needs("operations") && (
        <>
          <PanelQueryState title="Operations" link="/operations" query={operations}>
            {(operationsData) => <OperationsSection operations={operationsData} />}
          </PanelQueryState>
          {focus === "operations" && <PassportOperationsSection query={passportOperations} />}
        </>
      )}
      {needs("audit") && (
        <CombinedPanelQueryState title="Audit" link="/audit" queries={[audit, release]} loadingLabel="Loading audit and release evidence...">
          {() => <AuditSection audit={audit.data!} release={release.data!.release_qualification} />}
        </CombinedPanelQueryState>
      )}
      {needs("release") && (
        <PanelQueryState title="Release scope" link="/release" query={release}>
          {(releaseData) => <ReleaseSection release={releaseData.release_qualification} />}
        </PanelQueryState>
      )}
      {needs("developer") && (
        <PanelQueryState title="SDK" link="/developer" query={sdk}>
          {(sdkData) => <DeveloperSection sdk={sdkData.sdk_conformance} />}
        </PanelQueryState>
      )}
    </div>
  );
}

function ConsolePageHeader({ status }: { status?: string }) {
  const ready = status === "ready" || status === "operating";
  return (
    <header className="product-page-header">
      <h1 id="console-title">Overview</h1>
      {status ? <StatusChip status={ready ? "ready" : "degraded"} /> : null}
    </header>
  );
}

function PanelQueryState<T>({
  title,
  link,
  query,
  children,
}: {
  title: string;
  link: string;
  query: ProductQuery<T>;
  children: (data: T) => JSX.Element;
}) {
  if (query.error) {
    return (
      <section className="product-panel" aria-labelledby={panelTitleId(title)}>
        <PanelHeading title={title} link={link} />
        <div className="product-panel-body">
          <ErrorState error={query.error} />
        </div>
      </section>
    );
  }
  if (!query.data) {
    return (
      <section className="product-panel" aria-labelledby={panelTitleId(title)}>
        <PanelHeading title={title} link={link} />
        <div className="product-loading-state" role="status">
          Loading {title.toLowerCase()}...
        </div>
      </section>
    );
  }
  return (
    <div className="product-section-with-freshness">
      {children(query.data)}
      <FreshnessStamp asOf={query.asOf} onRefresh={query.refresh} />
    </div>
  );
}

function CombinedPanelQueryState({
  title,
  link,
  queries,
  loadingLabel,
  children,
}: {
  title: string;
  link: string;
  queries: ProductQuery<unknown>[];
  loadingLabel: string;
  children: () => JSX.Element;
}) {
  const firstError = queries.find((query) => query.error)?.error;
  if (firstError) {
    return (
      <section className="product-panel" aria-labelledby={panelTitleId(title)}>
        <PanelHeading title={title} link={link} />
        <div className="product-panel-body">
          <ErrorState error={firstError} />
        </div>
      </section>
    );
  }
  if (queries.some((query) => !query.data)) {
    return (
      <section className="product-panel" aria-labelledby={panelTitleId(title)}>
        <PanelHeading title={title} link={link} />
        <div className="product-loading-state" role="status">
          {loadingLabel}
        </div>
      </section>
    );
  }
  const latestAsOf = queries.map((query) => query.asOf).filter(Boolean).join(" / ");
  return (
    <div className="product-section-with-freshness">
      {children()}
      <FreshnessStamp asOf={latestAsOf} onRefresh={() => queries.forEach((query) => query.refresh())} />
    </div>
  );
}

function FreshnessStamp({ asOf, onRefresh }: { asOf: string; onRefresh: () => void }) {
  return (
    <div className="product-freshness" aria-label={asOf ? `Panel refreshed at ${asOf}` : "Panel freshness pending"}>
      <span>{asOf ? `Last refreshed ${asOf}` : "Refresh pending"}</span>
      <button type="button" onClick={onRefresh}>
        Refresh panel
      </button>
    </div>
  );
}

function Metric({ label, value, tone = "plain" }: { label: string; value: number; tone?: "plain" | "warn" | "bad" }) {
  return (
    <div className={`product-metric product-metric-${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}

function WorkQueueSection({ queue }: { queue: WorkQueuePayload }) {
  return (
    <section className="product-panel" aria-labelledby="work-queue-title">
      <PanelHeading title="Work queue" link="/work-queue" />
      {queue.intervention_cases.length === 0 ? (
        <EmptyState
          title={queue.empty_state?.title || `No interventions for tenant ${queue.tenant_id || "unknown"}`}
          body={queue.empty_state?.plain_reason || queue.plain_reason || "Canonical actions needing operator work appear here."}
        />
      ) : (
        <div className="product-list">
          {queue.intervention_cases.map((item) => (
            <article
              key={item.intervention_id}
              className={`product-row ${item.priority === "critical" || item.priority === "high" ? "product-row-critical" : ""}`}
            >
              <div className="product-row-main">
                <div className="product-row-title">{item.action_case.headline}</div>
                <div className="product-row-meta">
                  <span className="mono">{item.action_id}</span>
                  <span>{item.intervention_type}</span>
                  <span>{item.next_safe_step}</span>
                </div>
              </div>
              <div className="product-row-side">
                <StatusChip status={item.priority === "critical" ? "blocked" : "attention"} label={item.priority} />
                <ActionStateBadge state={item.action_case.canonical.state} />
              </div>
            </article>
          ))}
        </div>
      )}
    </section>
  );
}

function WorkflowPackSection({ packs }: { packs: WorkflowPack[] }) {
  return (
    <section className="product-panel" aria-labelledby="workflow-packs-title">
      <PanelHeading title="Workflow packs" link="/workflow-packs" />
      <div className="product-table-wrap">
        <table className="product-table product-table-compact">
          <thead>
            <tr>
              <th>Pack</th>
              <th>Tier</th>
              <th>State</th>
              <th>Reason or proof</th>
            </tr>
          </thead>
          <tbody>
            {packs.map((pack) => {
              const packId = pack.pack_id || pack.workflow_id || "workflow-pack";
              const title = pack.title || pack.display_name || packId.replace(/_/g, " ");
              const status = pack.activation_status || (pack.pack_hash ? "active" : "blocked");
              const allowed = Boolean(pack.activation_allowed || pack.pack_hash);
              const reasonCodes = pack.reason_codes || [];
              return (
                <tr key={packId} className={allowed ? "" : "product-row-critical"}>
                  <td>
                    <strong>{title}</strong>
                    <span>{pack.domain || "Configured workflow pack"}</span>
                  </td>
                  <td>{pack.qualification_tier || "tenant-scoped"}</td>
                  <td>
                    <StatusChip status={allowed ? "ready" : "blocked"} label={status} />
                  </td>
                  <td>{reasonCodes.slice(0, 2).join(", ") || pack.pack_hash || "ready"}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function SafetyCaseSection({ safetyCases }: { safetyCases: SafetyCase[] }) {
  return (
    <section className="product-panel" aria-labelledby="safety-cases-title">
      <PanelHeading title="Safety cases" link="/safety-cases" />
      <div className="product-card-grid">
        {safetyCases.map((safetyCase) => (
          <article key={safetyCase.safety_case_id} className={`product-card ${safetyCase.activation_allowed ? "" : "product-card-blocked"}`}>
            <div className="product-card-top">
              <strong>{safetyCase.workflow_pack_id}</strong>
              <StatusChip status={safetyCase.activation_allowed ? "ready" : "degraded"} label={safetyCase.status} />
            </div>
            <ul className="product-node-list">
              {safetyCase.nodes.slice(0, 4).map((node) => (
                <li key={node.node_id}>
                  <span>{node.title}</span>
                  <StatusChip status={node.status === "ready" ? "ready" : "attention"} label={node.status} />
                </li>
              ))}
            </ul>
          </article>
        ))}
      </div>
    </section>
  );
}

function ReadinessSection({
  readiness,
  identity,
  workers,
}: {
  readiness: ReadinessPayload["readiness"];
  identity: IdentityPayload;
  workers: WorkerPayload;
}) {
  return (
    <section className="product-panel" aria-labelledby="readiness-title">
      <PanelHeading title="Readiness" link="/readiness" />
      <div className="product-card-grid">
        <article className="product-card">
          <div className="product-card-top">
            <strong>Safety DAG</strong>
            <StatusChip status={readiness.ready ? "ready" : "blocked"} label={readiness.ready ? "ready" : "blocked"} />
          </div>
          <p>{readiness.local_scope_only ? "Local product boundary is measured separately from production certification." : "Deployment scope readiness."}</p>
          <div className="product-row-meta">
            <span>{readiness.blocking_node_ids.length} blockers</span>
            <span>{identity.browser_header_authority_allowed ? "header authority enabled" : "browser headers are not authority"}</span>
          </div>
        </article>
        <article className="product-card">
          <div className="product-card-top">
            <strong>Workers</strong>
            <StatusChip status={workers.missing_workers.length ? "attention" : "ready"} label={workers.missing_workers.length ? "missing leases" : "leased"} />
          </div>
          <p>Required: {workers.required_workers.join(", ")}</p>
          <div className="product-row-meta">
            <span>SQLite leases: {workers.local_sqlite_worker_protocol_supported ? "supported" : "missing"}</span>
            <span>PostgreSQL topology: {workers.postgres_topology_supported ? "supported" : "not qualified"}</span>
          </div>
        </article>
      </div>
      <div className="product-list">
        {readiness.nodes.map((node) => (
          <article key={node.node_id} className={`product-row ${node.status === "ready" ? "" : "product-row-critical"}`}>
            <div className="product-row-main">
              <div className="product-row-title">{node.node_id}</div>
              <div className="product-row-meta">
                <span>{node.remediation || "Ready"}</span>
                <span>{node.reason_codes.join(", ") || "no blocker"}</span>
              </div>
            </div>
            <div className="product-row-side">
              <StatusChip status={node.status === "ready" ? "ready" : "blocked"} label={node.status} />
            </div>
          </article>
        ))}
      </div>
    </section>
  );
}

function ReleaseSection({ release }: { release: ReleasePayload["release_qualification"] }) {
  return (
    <section className="product-panel" aria-labelledby="release-scope-title">
      <PanelHeading title="Release scope" link="/release" />
      <div className="product-card-grid">
        <article className="product-card">
          <div className="product-card-top">
            <strong>Local productization</strong>
            <StatusChip status={release.local_productization_complete ? "ready" : "blocked"} label={release.local_productization_complete ? "complete" : "blocked"} />
          </div>
          <p>{release.supported_scope || "Local scope is not named."}</p>
        </article>
        <article className="product-card">
          <div className="product-card-top">
            <strong>Production certification</strong>
            <StatusChip status={release.production_certification_complete ? "ready" : "blocked"} label={release.production_certification_complete ? "complete" : "not complete"} />
          </div>
          <p>{release.unsupported_scope || "Production certification requires external evidence."}</p>
        </article>
      </div>
      <div className="product-list">
        {release.external_blockers.map((blocker) => (
          <article key={blocker} className="product-row product-row-critical">
            <div className="product-row-main">
              <div className="product-row-title">{blocker.replace(/_/g, " ")}</div>
              <div className="product-row-meta">
                <span>External evidence required before production claim.</span>
              </div>
            </div>
            <div className="product-row-side">
              <StatusChip status="blocked" label="not certified" />
            </div>
          </article>
        ))}
      </div>
    </section>
  );
}

function DeveloperSection({ sdk }: { sdk: SdkPayload["sdk_conformance"] }) {
  return (
    <section className="product-panel" aria-labelledby="sdk-title">
      <PanelHeading title="SDK" link="/developer" />
      <div className="product-card-grid">
        <article className="product-card">
          <strong>Proposal SDK</strong>
          <p>{sdk.python_proposal_sdk || "not configured"}</p>
          <div className="product-row-meta">
            <span>{sdk.http_proposal_endpoint || "/api/v1/action-proposals"}</span>
            <span>{sdk.api_v2_command_envelope || "/api/v2/action-cases/{action_id}/commands/{command}"}</span>
          </div>
        </article>
        <article className="product-card">
          <strong>Capability boundary</strong>
          <p>Agents receive proposal capability only. Kernel writer capability is not exposed.</p>
          <div className="product-row-meta">
            <span>writer exposed: {sdk.writer_capability_exposed_to_agent ? "yes" : "no"}</span>
            <span>internal imports in samples: {sdk.external_samples_import_internal_kernel ? "yes" : "no"}</span>
          </div>
        </article>
      </div>
    </section>
  );
}

function GuardrailsSection({ guardrails }: { guardrails: GuardrailsPayload }) {
  const activeCount = guardrails.active_policies?.length || 0;
  return (
    <section className="product-panel" aria-labelledby="guardrails-title">
      <PanelHeading title="Guardrails" link="/guardrails" />
      <div className="product-card-grid">
        <article className="product-card">
          <div className="product-card-top">
            <strong>Policy plane</strong>
            <StatusChip status={activeCount ? "ready" : "attention"} label={activeCount ? "active" : "template"} />
          </div>
          <p>{guardrails.policy_engine}. LLM policy assistance remains {guardrails.llm_policy_authoring}.</p>
          <div className="product-row-meta">
            <span>{guardrails.policies.length} catalog policies</span>
            <span>{activeCount} active revisions</span>
          </div>
        </article>
        {guardrails.policies.slice(0, 3).map((policy) => (
          <article key={policy.policy_id} className="product-card">
            <div className="product-card-top">
              <strong>{policy.policy_id}</strong>
              <StatusChip status="blocked" label={policy.status || "draft"} />
            </div>
            <p>{(policy.reason_codes || ["policy_not_activated"]).join(", ")}</p>
          </article>
        ))}
      </div>
    </section>
  );
}

function IntegrationsSection({ integrations }: { integrations: IntegrationsPayload }) {
  return (
    <section className="product-panel" aria-labelledby="integrations-title">
      <PanelHeading title="Integrations" link="/integrations" />
      <div className="product-card-grid">
        <IntegrationCard title="Connector bundles" count={integrations.connector_bundles.length} />
        <IntegrationCard title="Trusted evidence sources" count={integrations.evidence_sources.length} />
        <IntegrationCard title="Outcome verifications" count={integrations.outcome_verifications.length} />
      </div>
    </section>
  );
}

function IntegrationCard({ title, count }: { title: string; count: number }) {
  return (
    <article className="product-card">
      <div className="product-card-top">
        <strong>{title}</strong>
        <StatusChip status={count ? "attention" : "blocked"} label={`${count}`} />
      </div>
      <p>Read-only product projection. Activation must go through durable contracts and receipts.</p>
    </article>
  );
}

function OperationsSection({ operations }: { operations: OperationsPayload }) {
  return (
    <section className="product-panel" aria-labelledby="operations-title">
      <PanelHeading title="Operations" link="/operations" />
      <div className="product-list">
        <article className="product-row">
          <div className="product-row-main">
            <div className="product-row-title">{operations.runtime_posture}</div>
            <div className="product-row-meta">
              <span>{operations.plain_reason}</span>
            </div>
          </div>
          <div className="product-row-side">
            <StatusChip status={operations.product_control_readiness?.ready ? "ready" : "attention"} label="readiness" />
          </div>
        </article>
        {operations.mandatory_drills.slice(0, 6).map((drill) => (
          <article key={drill} className="product-row">
            <div className="product-row-main">
              <div className="product-row-title">{drill.replace(/_/g, " ")}</div>
              <div className="product-row-meta">
                <span>Drill evidence required before production certification.</span>
              </div>
            </div>
          </article>
        ))}
      </div>
    </section>
  );
}

function PassportOperationsSection({ query }: { query: ProductQuery<PassportOperationsPayload> }) {
  if (query.error) {
    return (
      <section className="product-panel" aria-labelledby="passport-operations-title">
        <PanelHeading title="Consequence Passport operations" link="/operations" />
        <div className="product-panel-body">
          <p>Passport operations are unavailable for this principal.</p>
          <p className="product-muted">{query.error.whyItMatters || "No Passport queue data was disclosed."}</p>
        </div>
      </section>
    );
  }
  if (!query.data) {
    return (
      <section className="product-panel" aria-labelledby="passport-operations-title">
        <PanelHeading title="Consequence Passport operations" link="/operations" />
        <div className="product-loading-state" role="status">Loading tenant Passport posture...</div>
      </section>
    );
  }
  const data = query.data;
  return (
    <section className="product-panel" aria-labelledby="passport-operations-title">
      <PanelHeading title="Consequence Passport operations" link="/operations" />
      <p className="product-muted">
        Tenant-scoped advisory posture only. Development signatures are not managed proof and do not change action success.
      </p>
      <div className="product-metrics">
        <Metric label="Recorded envelopes" value={data.envelope_count} />
        <Metric label="Retries" value={data.retry_count} tone={data.retry_count ? "warn" : "plain"} />
        <Metric label="Interventions" value={data.intervention_count} tone={data.intervention_count ? "bad" : "plain"} />
      </div>
      <div className="product-row-meta">
        <span>Oldest pending: {data.oldest_pending.created_at || "none"}</span>
        <span>Age seconds: {data.oldest_pending.age_seconds ?? 0}</span>
      </div>
      <div className="product-list">
        {data.alerts.map((alert) => (
          <article key={alert} className="product-row product-row-critical">
            <div className="product-row-main"><div className="product-row-title">{alert.replace(/_/g, " ")}</div></div>
            <div className="product-row-side"><StatusChip status="attention" label="advisory" /></div>
          </article>
        ))}
      </div>
    </section>
  );
}

function AuditSection({ audit, release }: { audit: AuditPayload; release: ReleasePayload["release_qualification"] }) {
  return (
    <section className="product-panel" aria-labelledby="audit-title">
      <PanelHeading title="Audit" link="/audit" />
      <div className="product-card-grid">
        <article className="product-card">
          <div className="product-card-top">
            <strong>Route inventory</strong>
            <StatusChip status={audit.unclassified_route_count || audit.duplicate_route_count ? "blocked" : "ready"} label="classified" />
          </div>
          <p className="mono">{audit.route_inventory_hash || "route hash unavailable"}</p>
        </article>
        <article className="product-card">
          <div className="product-card-top">
            <strong>Release scope</strong>
            <StatusChip status={release.production_certification_complete ? "ready" : "attention"} label="local only" />
          </div>
          <p>{audit.audit_export_secret_policy}. External blockers: {(release.external_blockers || []).slice(0, 2).join(", ") || "none"}.</p>
        </article>
      </div>
    </section>
  );
}

function PanelHeading({ title, link }: { title: string; link: string }) {
  return (
    <div className="product-panel-heading">
      <h2 id={panelTitleId(title)}>{title}</h2>
      <Link to={link}>View {title.toLowerCase()}</Link>
    </div>
  );
}

function panelTitleId(title: string): string {
  return `${title.toLowerCase().replace(/\s+/g, "-")}-title`;
}
