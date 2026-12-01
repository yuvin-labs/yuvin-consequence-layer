import { useEffect, useId, useRef, useState, useSyncExternalStore } from "react";
import { ConsoleApiError, getConsole } from "../api/client";
import { getOperatorToken, subscribeOperatorToken } from "../app/operator";
import "./investigation.css";

type Step = { step_id: string; label: string; reason_code: string };
type Identity = { case_id: string; tenant_id: string; action_id: string; connector_id: string;
  action_type: string; canonical_state: string; state_version: number; as_of: string };
type Observation = { observation_id: string; kind: string; status: string; source: string;
  observed_at: string; available_at: string; source_ref: string | null };
type Projection = {
  case: Identity & { deadline_at: string | null; observations: Observation[] };
  decision: Identity & { strategy: "runbook" | "model"; recommended_step: Step;
    eligible_alternatives: Step[]; reason_codes: string[]; unresolved_questions: string[];
    retry_new_effect_blocked: boolean; model_status: keyof typeof MODEL_COPY;
    advisory_only: true; can_authorize: false; can_execute: false; can_verify: false };
  read_only: true; writer: "none";
};
const MODEL_COPY = {
  not_configured: "Model not configured; deterministic runbook advice.",
  invalid: "Model invalid; deterministic runbook fallback.",
  no_eligible_scores: "Model had no eligible scores; deterministic runbook fallback.",
  used: "Model selected among eligible advice steps.",
};
const STEPS = ["inspect_evidence", "inspect_authority", "inspect_attempt", "refresh_readback", "wait", "escalate", "review_record"];
const KINDS = ["evidence", "authority", "attempt", "readback", "descriptor", "proof_hold"];
const STATUSES = ["present", "missing", "unknown", "stale", "contradictory", "incomplete"];
const IDENTITIES = ["case_id", "tenant_id", "action_id", "connector_id", "action_type", "canonical_state", "state_version", "as_of"] as const;
const object = (value: unknown): value is Record<string, unknown> => !!value && typeof value === "object" && !Array.isArray(value);
const text = (value: unknown): value is string => typeof value === "string" && value.length > 0 && value.length <= 256 && value.trim() === value && !/[\u0000-\u001f]/.test(value);
const timestamp = (value: unknown): value is string => typeof value === "string" && value.length <= 40 && /(?:Z|[+-]\d{2}:\d{2})$/.test(value) && Number.isFinite(Date.parse(value));
const strings = (value: unknown, max: number): value is string[] => Array.isArray(value) && value.length <= max && value.every(text);
const step = (value: unknown): value is Step => object(value) && typeof value.step_id === "string" && STEPS.includes(value.step_id) && text(value.label) && text(value.reason_code);

/** Validate the fields we render and the advisory boundary before exposing any advice. */
function validateProjection(value: unknown, actionId: string, tenantId: string): Projection | null {
  if (!object(value) || value.schema_version !== "yuvin.api.v2.investigation.v1" || !timestamp(value.generated_at) || !object(value.data)) return null;
  const data = value.data; const c = data.case; const d = data.decision;
  if (data.read_only !== true || data.writer !== "none" || !object(c) || !object(d)) return null;
  for (const key of IDENTITIES) {
    if (c[key] !== d[key]) return null;
    if (key === "state_version") { if (!Number.isSafeInteger(c[key]) || (c[key] as number) < 1) return null; }
    else if (key === "as_of") { if (!timestamp(c[key])) return null; }
    else if (!text(c[key])) return null;
  }
  if (c.action_id !== actionId || c.tenant_id !== tenantId || d.tenant_id !== tenantId ||
    (c.deadline_at !== null && !timestamp(c.deadline_at))) return null;
  if (!Array.isArray(c.observations) || c.observations.length > 64) return null;
  const ids = new Set<string>();
  for (const o of c.observations) {
    if (!object(o) || !text(o.observation_id) || ids.has(o.observation_id) || !text(o.source) ||
      typeof o.kind !== "string" || !KINDS.includes(o.kind) || typeof o.status !== "string" || !STATUSES.includes(o.status) ||
      !timestamp(o.observed_at) || !timestamp(o.available_at) || Date.parse(o.observed_at) > Date.parse(o.available_at) ||
      Date.parse(o.available_at) > Date.parse(c.as_of as string) || (o.source_ref !== null && !text(o.source_ref))) return null;
    ids.add(o.observation_id);
  }
  if (d.advisory_only !== true || d.can_authorize !== false || d.can_execute !== false || d.can_verify !== false ||
    typeof d.retry_new_effect_blocked !== "boolean" || !step(d.recommended_step) ||
    !Array.isArray(d.eligible_alternatives) || d.eligible_alternatives.length > 6 || !d.eligible_alternatives.every(step) ||
    !strings(d.reason_codes, 128) || !strings(d.unresolved_questions, 64) ||
    typeof d.model_status !== "string" || !Object.prototype.hasOwnProperty.call(MODEL_COPY, d.model_status) ||
    (d.strategy !== "runbook" && d.strategy !== "model") || (d.strategy === "model") !== (d.model_status === "used")) return null;
  const stepIds = [d.recommended_step.step_id, ...d.eligible_alternatives.map((item) => item.step_id)];
  if (new Set(stepIds).size !== stepIds.length) return null;
  return data as unknown as Projection;
}

type RequestState = { actionId: string; version: number; tenantId: string; token: string; refresh: number } & (
  { status: "ready"; data: Projection } | { status: "error" | "stale"; message: string }
);

export function InvestigationPanel({ actionId, stateVersion, tenantId }: { actionId: string; stateVersion: number; tenantId: string }) {
  const token = useSyncExternalStore(subscribeOperatorToken, getOperatorToken, () => "");
  const [refresh, setRefresh] = useState(0);
  const [result, setResult] = useState<RequestState | null>(null);
  const epoch = useRef(0);
  const renderScope = useRef({ actionId, stateVersion, tenantId, token, refresh });
  renderScope.current = { actionId, stateVersion, tenantId, token, refresh };
  const headingId = useId();
  // Render-time scope guard prevents a previous projection flashing before effect cleanup.
  const current = !text(tenantId) ? { status: "error" as const, message: "Visible tenant is unavailable. Refresh the action cases view before inspecting advice." }
    : result && result.tenantId === tenantId && result.actionId === actionId && result.version === stateVersion &&
    result.token === token && token === getOperatorToken() && result.refresh === refresh ? result : null;

  useEffect(() => {
    const requestEpoch = ++epoch.current;
    const controller = new AbortController();
    const scope = { actionId, version: stateVersion, tenantId, token, refresh };
    const active = () => !controller.signal.aborted && epoch.current === requestEpoch && getOperatorToken() === token &&
      renderScope.current.tenantId === tenantId && renderScope.current.actionId === actionId &&
      renderScope.current.stateVersion === stateVersion && renderScope.current.token === token && renderScope.current.refresh === refresh;
    setResult(null);
    if (!text(tenantId)) return () => { controller.abort(); ++epoch.current; };
    void getConsole<Projection>(`/api/v2/action-cases/${encodeURIComponent(actionId)}/investigation`, { signal: controller.signal })
      .then((response) => {
        if (!active()) return;
        const data = validateProjection(response, actionId, tenantId);
        if (!data) setResult({ ...scope, status: "error", message: "Investigation data is missing or invalid. Refresh the action cases view, then inspect again." });
        else if (data.case.state_version !== stateVersion) setResult({ ...scope, status: "stale", message: "Action version changed. Refresh the action cases view, then inspect the latest version." });
        else setResult({ ...scope, status: "ready", data });
      }).catch((error: unknown) => {
        if (!active() || (error instanceof Error && error.name === "AbortError")) return;
        const apiError = error as ConsoleApiError | null;
        setResult({ ...scope, status: "error", message: apiError?.whyItMatters || "Investigation could not be loaded. Refresh inspection to try again." });
      });
    return () => { controller.abort(); ++epoch.current; };
  }, [actionId, stateVersion, tenantId, token, refresh]);

  const data = current?.status === "ready" ? current.data : null;
  return <section className="investigation-panel" aria-labelledby={headingId} aria-busy={!current}>
    <div className="product-panel-heading investigation-heading">
      <div><h3 id={headingId}>Investigation advice</h3><p className="mono">{actionId}</p></div>
      <button type="button" className="product-command-button" aria-disabled={!current} onClick={() => { if (current) setRefresh((value) => value + 1); }}>Refresh investigation</button>
    </div>
    <p className="investigation-boundary">Read-only advice. This panel cannot authorize, execute, or verify an action.</p>
    {!current && <div className="investigation-loading" role="status"><strong>Loading investigation...</strong><span>Reading the current action projection.</span><div className="investigation-placeholder" aria-hidden="true" /></div>}
    {current && current.status !== "ready" && <div className="product-command-error" role="alert"><strong>{current.status === "stale" ? "Stale investigation" : "Investigation unavailable"}</strong><span>{current.message}</span></div>}
    {data && <>
      <dl className="investigation-facts">
        <div><dt>Canonical state</dt><dd>{data.case.canonical_state}</dd></div>
        <div><dt>State version</dt><dd>Version {data.case.state_version}</dd></div>
        <div><dt>Observed as of</dt><dd><time dateTime={data.case.as_of}>{data.case.as_of}</time></dd></div>
        <div><dt>Connector</dt><dd>{data.case.connector_id === "unknown" ? "Connector identity unavailable" : data.case.connector_id}</dd></div>
      </dl>
      <div className="investigation-recommendation"><h4>Recommended next inspection</h4><p className="investigation-step">{data.decision.recommended_step.label}</p><p className="mono">{data.decision.recommended_step.reason_code}</p></div>
      <p className="investigation-model">{MODEL_COPY[data.decision.model_status]}</p>
      <div className={data.decision.retry_new_effect_blocked ? "investigation-retry is-blocked" : "investigation-retry"}>
        <strong>{data.decision.retry_new_effect_blocked ? "New effect retry is blocked" : "No additional retry restriction from this advice"}</strong>
        <p>{data.decision.retry_new_effect_blocked ? "Investigate the original attempt before considering another effect." : "Canonical command controls still determine what is permitted."} Advice never grants permission to retry.</p>
      </div>
      <div className="investigation-details">
        <section><h4>Why this advice</h4>{data.decision.reason_codes.length ? <ul>{data.decision.reason_codes.map((code) => <li className="mono" key={code}>{code}</li>)}</ul> : <p>No additional reason codes were recorded.</p>}</section>
        <section><h4>Unresolved questions</h4>{data.decision.unresolved_questions.length ? <ul>{data.decision.unresolved_questions.map((question) => <li key={question}>{question}</li>)}</ul> : <p>No unresolved questions are recorded in this projection.</p>}</section>
      </div>
      <section className="investigation-evidence"><h4>Evidence qualifications</h4><p>Internal projection observations are not proof of a provider outcome. This projection contains no provider outcome witness. Missing or incomplete reads do not establish that no effect occurred.</p>
        {data.case.observations.length ? <ul className="investigation-observations">{data.case.observations.map((observation) => <li key={observation.observation_id}>
          <div><strong>{observation.kind.replace(/_/g, " ")}</strong><span className="investigation-qualification">{observation.status}</span></div>
          <span className="mono">{observation.source}</span><span>Available <time dateTime={observation.available_at}>{observation.available_at}</time></span>
        </li>)}</ul> : <p>No observations are available. Absence is not a no-effect witness.</p>}
      </section>
      <section><h4>Other eligible advice</h4>{data.decision.eligible_alternatives.length ? <ul>{data.decision.eligible_alternatives.map((alternative) => <li key={alternative.step_id}>{alternative.label} <span className="mono">({alternative.reason_code})</span></li>)}</ul> : <p>No alternative inspection steps are eligible.</p>}</section>
    </>}
  </section>;
}
