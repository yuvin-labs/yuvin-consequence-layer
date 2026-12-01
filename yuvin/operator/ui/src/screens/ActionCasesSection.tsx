import { useId, useRef, useState } from "react";
import { Link } from "../app/router";
import {
  downloadConsoleJson,
  getConsole,
  postJson,
  type ConsoleApiError,
  type Envelope,
} from "../api/client";
import { ActionStateBadge } from "../components/ActionStateBadge";
import { EmptyState } from "../components/EmptyState";
import { StatusChip } from "../components/StatusChip";
import { InvestigationPanel } from "./InvestigationPanel";

export type ActionCase = {
  case_id: string;
  action_id?: string;
  headline: string;
  business_status: string;
  status_label: string;
  next_safe_step: string;
  quarantine: boolean;
  canonical: { state: string; state_version: number; state_successful: boolean };
  blocking_reason_codes: string[];
  safe_command_controls?: {
    command: string;
    requires_expected_state: string;
    requires_expected_state_version: number;
  }[];
};

export type ActionCasePayload = {
  tenant_id: string;
  action_cases: ActionCase[];
  empty_state?: {
    empty: boolean;
    title: string;
    plain_reason: string;
  };
};

type ActionProofGraph = {
  action_id: string;
  canonical_state: string;
  authority_ready: boolean;
  dispatch_ready: boolean;
  closure_ready: boolean;
  successful: boolean;
  proof_graph_hash: string;
  rails?: Record<string, string[]>;
  nodes: Record<
    string,
    {
      status: string;
      evidence_hash: string;
      identity: Record<string, string | number | string[]>;
      reason_code: string;
      rail?: "epistemic" | "authority" | "reality";
      verification_level?: "advisory" | "canonical";
      can_authorize?: boolean;
      can_execute?: boolean;
      satisfies_required_evidence?: boolean;
    }
  >;
};

type CommandDescriptorRow = {
  command: string;
  path: string;
  idempotency_key: string;
  command_descriptor: Record<string, unknown>;
};

type CommandDescriptorPayload = {
  command_descriptors: CommandDescriptorRow[];
};

type CommandResultPayload = {
  canonical_command_result?: {
    status?: string;
    action?: { state?: string; state_successful?: boolean };
  };
};

type PassportProjection = {
  canonical: { state: string; state_version: number };
  passport: {
    availability: "available" | "not_requested" | "not_eligible" | string;
    reason_code?: string;
    intent: {
      intent_id: string;
      status: string;
      assurance_profile_hash?: string;
      assurance_profile_binding_hash?: string;
    } | null;
    envelope: {
      available: boolean;
      self_verified_at?: string;
      key_status?: string;
    };
    assurance: {
      level: string;
      managed: boolean;
      development_signature_not_managed_proof?: boolean;
    };
    action_transitioned: boolean;
  };
};

function freshPassportCommandId(actionId: string) {
  const stableAction = actionId.replace(/[^A-Za-z0-9._:-]/g, "-").slice(0, 96) || "action";
  const suffix = typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
    ? crypto.randomUUID().replace(/-/g, "")
    : `${Date.now()}`;
  return `passport-ui-${stableAction}-${suffix}`.slice(0, 256);
}

function downloadLocalJson(value: unknown, filename: string) {
  const blob = new Blob([JSON.stringify(value, null, 2) + "\n"], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

const CONSEQUENCE_STEPS = [
  "Proposed",
  "Evidence",
  "Approval",
  "Lock",
  "Readback",
  "Verified",
] as const;

function stateSpineStep(state: string): (typeof CONSEQUENCE_STEPS)[number] {
  const normalized = state.toUpperCase();
  if (normalized === "VERIFIED") return "Verified";
  if (
    normalized.includes("READBACK") ||
    normalized.includes("SETTLEMENT") ||
    normalized.includes("COMPENSATION")
  ) {
    return "Readback";
  }
  if (
    normalized.includes("EXECUT") ||
    normalized.includes("RESERVED") ||
    normalized.includes("LOCK")
  ) {
    return "Lock";
  }
  if (
    normalized.includes("AUTHOR") ||
    normalized.includes("APPROVAL") ||
    normalized.includes("DENIED")
  ) {
    return "Approval";
  }
  if (normalized.includes("EVIDENCE")) return "Evidence";
  return "Proposed";
}

function ConsequenceSpine({ state }: { state: string }) {
  const current = stateSpineStep(state);
  const currentIndex = CONSEQUENCE_STEPS.indexOf(current);
  return (
    <ol
      className="product-spine product-spine-compact"
      aria-label="Consequence verification path"
    >
      {CONSEQUENCE_STEPS.map((step, index) => (
        <li
          key={step}
          className={
            index < currentIndex ? "is-done" : index === currentIndex ? "is-active" : ""
          }
        >
          <span aria-hidden="true" />
          <strong>{step}</strong>
        </li>
      ))}
    </ol>
  );
}

function announceCommand(message: string) {
  window.dispatchEvent(
    new CustomEvent("yuvin-command-status", { detail: { message } }),
  );
}

function evidenceRefs(value: string): string[] {
  return Array.from(
    new Set(
      value
        .split(/[\n,]/)
        .map((item) => item.trim())
        .filter(Boolean),
    ),
  );
}

const PROOF_RAILS = ["epistemic", "authority", "reality"] as const;

const PROOF_RAIL_COPY: Record<(typeof PROOF_RAILS)[number], { title: string; detail: string }> = {
  epistemic: {
    title: "Context and source checks",
    detail: "Memory or topology can request a fresh source check. It cannot authorize, execute, or satisfy required evidence.",
  },
  authority: {
    title: "Authority",
    detail: "Policy, approval, identity, and reservation determine whether Consequence Layer may attempt the action.",
  },
  reality: {
    title: "Execution and source readback",
    detail: "Connector attempts and independent source observations determine what happened.",
  },
};

function proofNodesForRail(graph: ActionProofGraph, rail: (typeof PROOF_RAILS)[number]) {
  return Object.entries(graph.nodes).filter(([, node]) => (node.rail || "authority") === rail);
}

export function ActionCasesSection({
  payload,
  onChanged,
}: {
  payload: ActionCasePayload;
  onChanged: () => void;
}) {
  const cases = payload.action_cases;
  const [investigationSelection, setInvestigationSelection] = useState<{ tenantId: string; actionId: string } | null>(null);
  const investigationControl = useRef<HTMLButtonElement | null>(null);
  const investigationId = useId();
  const selectedInvestigation = investigationSelection?.tenantId === payload.tenant_id
    ? cases.find((item) => (item.action_id || item.case_id) === investigationSelection.actionId)
    : undefined;
  const [runningCommand, setRunningCommand] = useState("");
  const [commandResult, setCommandResult] = useState<{
    actionId: string;
    message: string;
    state: string;
  } | null>(null);
  const [commandError, setCommandError] = useState<{
    actionId: string;
    message: string;
    detail: string;
  } | null>(null);
  const [proofGraph, setProofGraph] = useState<ActionProofGraph | null>(null);
  const [proofLoading, setProofLoading] = useState("");
  const [proofError, setProofError] = useState("");
  const [evidenceInput, setEvidenceInput] = useState<Record<string, string>>({});
  const [passportByAction, setPassportByAction] = useState<Record<string, PassportProjection>>({});
  const [passportLoading, setPassportLoading] = useState("");
  const [passportError, setPassportError] = useState<Record<string, string>>({});
  const [passportNotice, setPassportNotice] = useState<Record<string, string>>({});

  async function inspectProof(item: ActionCase) {
    const actionId = item.action_id || item.case_id;
    setProofLoading(actionId);
    setProofError("");
    try {
      const response = await getConsole<{ proof_graph: ActionProofGraph }>(
        `/api/v2/action-cases/${encodeURIComponent(actionId)}/proof-graph`,
      );
      setProofGraph(response.data.proof_graph);
    } catch (error) {
      const apiError = error as ConsoleApiError;
      setProofError(
        apiError.whyItMatters || "The proof graph could not be loaded.",
      );
    } finally {
      setProofLoading("");
    }
  }

  async function submitCommand(item: ActionCase, command: string) {
    const actionId = item.action_id || item.case_id;
    const key = `${actionId}:${command}`;
    const handles =
      command === "admit_evidence" ? evidenceRefs(evidenceInput[actionId] || "") : [];
    if (command === "admit_evidence" && handles.length === 0) {
      setCommandError({
        actionId,
        message: "trusted_evidence_handle_required",
        detail: "Enter a handle already issued by a configured trusted evidence source.",
      });
      return;
    }
    setRunningCommand(key);
    setCommandResult(null);
    setCommandError(null);
    announceCommand(
      `Sending ${command} command for action ${actionId}. No completion is shown until canonical VERIFIED.`,
    );
    try {
      const descriptors = await getConsole<CommandDescriptorPayload>(
        `/api/v2/action-cases/${encodeURIComponent(actionId)}/commands`,
      );
      const row = descriptors.data.command_descriptors.find(
        (candidate) => candidate.command === command,
      );
      if (!row) {
        throw new Error(
          "The trusted principal does not have a server-issued descriptor for this command.",
        );
      }
      const response = await postJson<Envelope<CommandResultPayload>>(
        row.path,
        {
          command_descriptor: row.command_descriptor,
          ...(handles.length ? { evidence_refs: handles } : {}),
        },
        { headers: { "Idempotency-Key": row.idempotency_key } },
      );
      const result = response.data.canonical_command_result;
      setCommandResult({
        actionId,
        state: result?.action?.state || "unknown",
        message: `${result?.status || "command_accepted"}; this is not completion until canonical VERIFIED.`,
      });
      announceCommand(
        `${command} command accepted for action ${actionId}; state is ${result?.action?.state || "unknown"}. This is not completion until canonical VERIFIED.`,
      );
      onChanged();
    } catch (error) {
      const apiError = error as ConsoleApiError;
      setCommandError({
        actionId,
        message:
          apiError.what ||
          (error instanceof Error ? error.message : "command_failed"),
        detail:
          apiError.whyItMatters || "No action was executed by the browser.",
      });
      announceCommand(
        `${command} failed for action ${actionId}. ${apiError.whyItMatters || "No action was executed by the browser."}`,
      );
    } finally {
      setRunningCommand("");
    }
  }

  async function inspectPassport(item: ActionCase) {
    const actionId = item.action_id || item.case_id;
    setPassportLoading(actionId);
    setPassportError((current) => ({ ...current, [actionId]: "" }));
    try {
      const response = await getConsole<PassportProjection>(
        `/api/v2/action-cases/${encodeURIComponent(actionId)}/consequence-passport`,
      );
      setPassportByAction((current) => ({ ...current, [actionId]: response.data }));
    } catch (error) {
      const apiError = error as ConsoleApiError;
      setPassportError((current) => ({
        ...current,
        [actionId]: apiError.whyItMatters || "Passport state is unavailable; no action changed.",
      }));
    } finally {
      setPassportLoading("");
    }
  }

  async function requestPassport(item: ActionCase) {
    const actionId = item.action_id || item.case_id;
    setPassportLoading(actionId);
    setPassportError((current) => ({ ...current, [actionId]: "" }));
    try {
      await postJson<Envelope<unknown>>(
        "/api/v2/consequence-passports/issuance",
        {
          action_id: actionId,
          expected_state_version: item.canonical.state_version,
          command_id: freshPassportCommandId(actionId),
        },
      );
      const message = "Passport issuance is queued. It does not change action success.";
      setPassportNotice((current) => ({ ...current, [actionId]: message }));
      announceCommand(message);
      onChanged();
    } catch (error) {
      const apiError = error as ConsoleApiError;
      setPassportError((current) => ({
        ...current,
        [actionId]: apiError.whyItMatters || "Passport issuance was not queued; action success is unchanged.",
      }));
    } finally {
      setPassportLoading("");
    }
  }

  async function exportPassport(intentId: string, actionId: string) {
    try {
      const document = await downloadConsoleJson(
        `/api/v2/consequence-passports/${encodeURIComponent(intentId)}/download`,
      );
      downloadLocalJson(document, `consequence-passport-${intentId}.json`);
      setPassportNotice((current) => ({ ...current, [actionId]: "Immutable Passport JSON downloaded locally." }));
    } catch (error) {
      const apiError = error as ConsoleApiError;
      setPassportError((current) => ({
        ...current,
        [actionId]: apiError.whyItMatters || "Passport download is unavailable; no action changed.",
      }));
    }
  }

  async function copyVerifyTemplate(actionId: string) {
    const template = "yuvin-passport verify --trust-bundle <pinned-trust-bundle.json> --passport <downloaded-passport.json>";
    try {
      await navigator.clipboard.writeText(template);
      setPassportNotice((current) => ({ ...current, [actionId]: "Verification command template copied. Supply a separately pinned trust bundle." }));
    } catch {
      setPassportError((current) => ({
        ...current,
        [actionId]: "The browser could not copy the verification template. No action changed.",
      }));
    }
  }

  return (
    <section className="product-panel" aria-labelledby="action-cases-title">
      <div className="product-panel-heading">
        <div>
          <h2 id="action-cases-title">Action cases</h2>
          <p>
            Trusted tenant: <span className="mono">{payload.tenant_id || "unknown"}</span>
          </p>
        </div>
        <Link to="/action-cases">Open view</Link>
      </div>
      {cases.length === 0 ? (
        <EmptyState
          title={
            payload.empty_state?.title ||
            `No action cases for tenant ${payload.tenant_id || "unknown"}`
          }
          body={
            payload.empty_state?.plain_reason ||
            "No canonical actions are visible to this trusted tenant."
          }
        />
      ) : (
        <div className="product-table-wrap">
          <table className="product-table">
            <thead>
              <tr>
                <th>Case</th>
                <th>State</th>
                <th>Next safe step</th>
                <th>Quarantine</th>
                <th>Commands</th>
              </tr>
            </thead>
            <tbody>
              {cases.map((item) => {
                const actionId = item.action_id || item.case_id;
                const controls = item.safe_command_controls || [];
                const passport = passportByAction[actionId]?.passport;
                const passportIsVerifiedEligible = item.canonical.state === "VERIFIED";
                const canAdmitEvidence = controls.some(
                  (control) => control.command === "admit_evidence",
                );
                return (
                  <tr key={item.case_id}>
                    <td>
                      <strong>{item.headline}</strong>
                      <span className="mono">{item.case_id}</span>
                    </td>
                    <td>
                      <ActionStateBadge
                        state={item.canonical.state}
                        label={item.status_label}
                      />
                      <ConsequenceSpine state={item.canonical.state} />
                    </td>
                    <td>{item.next_safe_step}</td>
                    <td>{item.quarantine ? "Yes" : "No"}</td>
                    <td>
                      {canAdmitEvidence && (
                        <label className="product-evidence-input">
                          <span>Trusted evidence handles</span>
                          <textarea
                            aria-label="Trusted evidence handles"
                            rows={2}
                            value={evidenceInput[actionId] || ""}
                            onChange={(event) =>
                              setEvidenceInput((current) => ({
                                ...current,
                                [actionId]: event.target.value,
                              }))
                            }
                            placeholder="One trusted source handle per line"
                          />
                          <small>
                            Raw evidence is rejected; only handles already bound by a trusted source are accepted.
                          </small>
                        </label>
                      )}
                      <div className="product-command-set">
                        <button
                          type="button"
                          className="product-command-button"
                          aria-expanded={!!selectedInvestigation && (selectedInvestigation.action_id || selectedInvestigation.case_id) === actionId}
                          aria-controls={investigationId}
                          data-investigation-control="true"
                          onClick={(event) => {
                            investigationControl.current = event.currentTarget;
                            setInvestigationSelection({ tenantId: payload.tenant_id, actionId });
                          }}
                        >
                          Inspect investigation
                        </button>
                        <button
                          type="button"
                          className="product-command-button"
                          disabled={proofLoading === actionId}
                          onClick={() => inspectProof(item)}
                        >
                          {proofLoading === actionId ? "Loading proof..." : "Why authorized?"}
                        </button>
                        {passportIsVerifiedEligible && (
                          <button
                            type="button"
                            className="product-command-button"
                            disabled={passportLoading === actionId}
                            onClick={() => inspectPassport(item)}
                          >
                            {passportLoading === actionId ? "Loading Passport..." : "Inspect Passport"}
                          </button>
                        )}
                        {controls.length === 0 ? (
                          <span className="product-command-availability">
                            No action commands are available for your role.
                          </span>
                        ) : (
                          controls.map((control) => {
                            const pending = runningCommand === `${actionId}:${control.command}`;
                            return (
                              <button
                                key={control.command}
                                type="button"
                                className="product-command-button"
                                disabled={pending}
                                onClick={() => submitCommand(item, control.command)}
                              >
                                {pending
                                  ? "Sending..."
                                  : control.command === "admit_evidence"
                                    ? "Admit trusted evidence"
                                    : `Send ${control.command} command`}
                              </button>
                            );
                          })
                        )}
                      </div>
                      {commandResult?.actionId === actionId && (
                        <div className="product-command-result" role="status">
                          <strong>{commandResult.state}</strong>
                          <span>{commandResult.message}</span>
                        </div>
                      )}
                      {commandError?.actionId === actionId && (
                        <div className="product-command-error" role="alert">
                          <strong>{commandError.message}</strong>
                          <span>{commandError.detail}</span>
                        </div>
                      )}
                      {passportError[actionId] && (
                        <div className="product-command-error" role="alert">
                          <strong>Passport unavailable</strong>
                          <span>{passportError[actionId]}</span>
                        </div>
                      )}
                      {passportNotice[actionId] && (
                        <div className="product-command-result" role="status">
                          <strong>Passport notice</strong>
                          <span>{passportNotice[actionId]}</span>
                        </div>
                      )}
                      {passport && (
                        <section className="product-proof-rail" aria-label="Consequence Passport status">
                          <h4>Consequence Passport</h4>
                          <p>
                            Canonical <strong>{item.canonical.state}</strong> is separate from Passport issuance state.
                          </p>
                          {passport.assurance.level === "development" && (
                            <div className="product-command-error" role="status">
                              <strong>Development signature only</strong>
                              <span>This development signature is not managed proof and does not change action success.</span>
                            </div>
                          )}
                          <div className="product-row-meta">
                            <span>Issuance: {passport.intent?.status || passport.availability}</span>
                            <span>Key status: {passport.envelope.key_status || "unavailable"}</span>
                            <span>Worker self-verification: {passport.envelope.self_verified_at || "not recorded"}</span>
                          </div>
                          {passport.intent && (
                            <div className="product-row-meta mono">
                              <span>Profile revision hash: {passport.intent.assurance_profile_hash || "not recorded"}</span>
                              <span>Profile binding hash: {passport.intent.assurance_profile_binding_hash || "not recorded"}</span>
                            </div>
                          )}
                          {passport.reason_code && <p className="product-muted">Reason: {passport.reason_code}</p>}
                          <div className="product-command-set">
                            {passport.availability === "not_requested" && (
                              <button
                                type="button"
                                className="product-command-button"
                                disabled={passportLoading === actionId}
                                onClick={() => requestPassport(item)}
                              >
                                Queue Passport issuance
                              </button>
                            )}
                            {passport.intent && passport.envelope.available && (
                              <button
                                type="button"
                                className="product-command-button"
                                onClick={() => exportPassport(passport.intent!.intent_id, actionId)}
                              >
                                Download immutable JSON
                              </button>
                            )}
                            {passport.intent && passport.envelope.available && (
                              <button
                                type="button"
                                className="product-command-button"
                                onClick={() => copyVerifyTemplate(actionId)}
                              >
                                Copy verify command
                              </button>
                            )}
                          </div>
                        </section>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {selectedInvestigation && (
        <div id={investigationId} key={`${payload.tenant_id}:${selectedInvestigation.action_id || selectedInvestigation.case_id}`}>
          <div className="investigation-selection">
            <button type="button" className="product-command-button" onClick={() => {
              setInvestigationSelection(null);
              investigationControl.current?.focus();
            }}>Close investigation</button>
          </div>
          <InvestigationPanel
            tenantId={payload.tenant_id}
            actionId={selectedInvestigation.action_id || selectedInvestigation.case_id}
            stateVersion={selectedInvestigation.canonical.state_version}
          />
        </div>
      )}
      {proofError && (
        <div className="product-command-error" role="alert">
          <strong>Proof graph unavailable</strong>
          <span>{proofError}</span>
        </div>
      )}
      {proofGraph && (
        <section
          className="product-proof-graph"
          aria-labelledby="action-proof-graph-title"
        >
          <div className="product-panel-heading">
            <div>
              <h3 id="action-proof-graph-title">Why this action is authorized</h3>
              <p className="mono">{proofGraph.action_id}</p>
            </div>
            <StatusChip
              status={proofGraph.successful ? "ready" : "blocked"}
              label={proofGraph.successful ? "source verified" : "not successful"}
            />
          </div>
          <div className="product-metrics">
            <div className="product-metric product-metric-plain">
              <span>Authority closed</span>
              <strong>{proofGraph.authority_ready ? 1 : 0}</strong>
            </div>
            <div className="product-metric product-metric-warn">
              <span>Dispatch ready</span>
              <strong>{proofGraph.dispatch_ready ? 1 : 0}</strong>
            </div>
            <div className="product-metric product-metric-warn">
              <span>Closure verified</span>
              <strong>{proofGraph.closure_ready ? 1 : 0}</strong>
            </div>
          </div>
          {PROOF_RAILS.map((rail) => {
            const nodes = proofNodesForRail(proofGraph, rail);
            if (nodes.length === 0) return null;
            const copy = PROOF_RAIL_COPY[rail];
            return (
              <section className="product-proof-rail" key={rail} aria-labelledby={`proof-rail-${rail}`}>
                <h4 id={`proof-rail-${rail}`}>{copy.title}</h4>
                <p className="product-muted">{copy.detail}</p>
                <div className="product-table-wrap">
                  <table className="product-table product-table-compact">
                    <thead>
                      <tr>
                        <th>Proof node</th>
                        <th>Status</th>
                        <th>Reason or evidence</th>
                      </tr>
                    </thead>
                    <tbody>
                      {nodes.map(([nodeId, node]) => (
                        <tr key={nodeId}>
                          <td>{nodeId.replace(/_/g, " ")}</td>
                          <td>
                            <StatusChip
                              status={
                                ["present", "owned", "clear", "complete", "no_candidate"].includes(node.status)
                                  ? "ready"
                                  : "blocked"
                              }
                              label={node.status.replace(/_/g, " ")}
                            />
                          </td>
                          <td className="mono">
                            {node.reason_code || node.evidence_hash || "recorded"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            );
          })}
          <p className="product-muted mono">{proofGraph.proof_graph_hash}</p>
        </section>
      )}
    </section>
  );
}
