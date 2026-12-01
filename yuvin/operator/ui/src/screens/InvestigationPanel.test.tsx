import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { setOperatorToken } from "../app/operator";
import { InvestigationPanel } from "./InvestigationPanel";

const api = vi.hoisted(() => ({ getConsole: vi.fn() }));
vi.mock("../api/client", async () => ({
  ...await vi.importActual<typeof import("../api/client")>("../api/client"),
  getConsole: api.getConsole,
}));

export function investigationResponse(actionId = "refund-1", version = 3, modelStatus = "not_configured", tenantId = "tenant-1") {
  const identity = { case_id: `investigation:${actionId}`, tenant_id: tenantId, action_id: actionId,
    connector_id: "unknown", action_type: "issue_refund", canonical_state: "EXECUTING",
    state_version: version, as_of: "2026-10-13T12:00:00Z" };
  return { schema_version: "yuvin.api.v2.investigation.v1", generated_at: identity.as_of,
    data: { read_only: true, writer: "none", case: { ...identity, deadline_at: null,
      observations: [{ observation_id: "attempt", kind: "attempt", status: "unknown", source: "canonical_projection",
        observed_at: identity.as_of, available_at: identity.as_of, source_ref: null }] },
      decision: { ...identity, strategy: modelStatus === "used" ? "model" : "runbook",
        recommended_step: { step_id: "inspect_attempt", label: `Inspect original attempt ${actionId}`, reason_code: "attempt_unresolved" },
        eligible_alternatives: [{ step_id: "escalate", label: "Escalate investigation", reason_code: "unresolved_effect" }],
        reason_codes: ["attempt_unresolved", "connector_identity_unavailable"], unresolved_questions: ["Which connector is bound?"],
        retry_new_effect_blocked: true, model_status: modelStatus, advisory_only: true,
        can_authorize: false, can_execute: false, can_verify: false } } };
}

function deferred() {
  let resolve!: (value: unknown) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}

beforeEach(() => { api.getConsole.mockReset(); sessionStorage.clear(); localStorage.clear(); });
afterEach(() => { sessionStorage.clear(); localStorage.clear(); });

test("loads a read-only recommendation, evidence qualifications and refreshes only inspection", async () => {
  api.getConsole.mockResolvedValue(investigationResponse());
  render(<InvestigationPanel tenantId="tenant-1" actionId="refund-1" stateVersion={3} />);
  expect(screen.getByRole("status")).toHaveTextContent("Loading investigation");
  expect(await screen.findByText("Inspect original attempt refund-1")).toBeInTheDocument();
  expect(screen.getByText(/cannot authorize, execute, or verify/i)).toBeInTheDocument();
  expect(screen.getByText("New effect retry is blocked")).toBeInTheDocument();
  expect(screen.getByText("Connector identity unavailable")).toBeInTheDocument();
  expect(screen.getByText(/no provider outcome witness/i)).toBeInTheDocument();
  expect(screen.getByText("unknown")).toBeInTheDocument();
  expect(screen.getByText("Which connector is bound?")).toBeInTheDocument();
  expect(api.getConsole).toHaveBeenCalledWith("/api/v2/action-cases/refund-1/investigation", { signal: expect.any(AbortSignal) });
  fireEvent.click(screen.getByRole("button", { name: "Refresh investigation" }));
  await waitFor(() => expect(api.getConsole).toHaveBeenCalledTimes(2));
  expect(await screen.findByText("Inspect original attempt refund-1")).toBeInTheDocument();
});

test("refresh stays keyboard focusable while busy and ignores repeated activation", async () => {
  const pending = deferred();
  api.getConsole.mockResolvedValueOnce(investigationResponse()).mockReturnValueOnce(pending.promise);
  render(<InvestigationPanel tenantId="tenant-1" actionId="refund-1" stateVersion={3} />);
  await screen.findByText("Inspect original attempt refund-1");
  const refresh = screen.getByRole("button", { name: "Refresh investigation" });
  refresh.focus();
  fireEvent.click(refresh);
  expect(refresh).toBeEnabled();
  expect(refresh).toHaveAttribute("aria-disabled", "true");
  expect(refresh).toHaveFocus();
  fireEvent.click(refresh);
  fireEvent.click(refresh);
  expect(api.getConsole).toHaveBeenCalledTimes(2);
  await act(async () => pending.resolve(investigationResponse()));
  expect(refresh).toHaveAttribute("aria-disabled", "false");
  expect(refresh).toHaveFocus();
});

test.each([
  ["not_configured", "Model not configured; deterministic runbook advice."],
  ["invalid", "Model invalid; deterministic runbook fallback."],
  ["no_eligible_scores", "Model had no eligible scores; deterministic runbook fallback."],
  ["used", "Model selected among eligible advice steps."],
])("explicitly labels model status %s", async (status, label) => {
  api.getConsole.mockResolvedValue(investigationResponse("refund-1", 3, status));
  render(<InvestigationPanel tenantId="tenant-1" actionId="refund-1" stateVersion={3} />);
  expect(await screen.findByText(label)).toBeInTheDocument();
});

test("shows authorization errors without previous advice", async () => {
  api.getConsole.mockResolvedValueOnce(investigationResponse()).mockRejectedValueOnce({ what: "trusted_principal_required", whyItMatters: "Sign in with a trusted operator token." });
  render(<InvestigationPanel tenantId="tenant-1" actionId="refund-1" stateVersion={3} />);
  await screen.findByText("Inspect original attempt refund-1");
  fireEvent.click(screen.getByRole("button", { name: "Refresh investigation" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Sign in with a trusted operator token.");
  expect(screen.queryByText("Inspect original attempt refund-1")).not.toBeInTheDocument();
});

test.each([null, { data: {} }, { ...investigationResponse(), schema_version: "wrong" },
  { ...investigationResponse(), data: { ...investigationResponse().data, read_only: false } },
  { ...investigationResponse(), data: { ...investigationResponse().data, decision: { ...investigationResponse().data.decision, can_execute: true } } },
  investigationResponse("other-action"),
])("rejects missing or invalid protected projection %#", async (response) => {
  api.getConsole.mockResolvedValue(response);
  render(<InvestigationPanel tenantId="tenant-1" actionId="refund-1" stateVersion={3} />);
  expect(await screen.findByRole("alert")).toHaveTextContent("Investigation data is missing or invalid");
  expect(screen.queryByText(/Inspect original attempt/)).not.toBeInTheDocument();
});

test("labels stale canonical versions without rendering their recommendation", async () => {
  api.getConsole.mockResolvedValue(investigationResponse("refund-1", 4));
  render(<InvestigationPanel tenantId="tenant-1" actionId="refund-1" stateVersion={3} />);
  expect(await screen.findByRole("alert")).toHaveTextContent("Action version changed");
  expect(screen.queryByText(/Inspect original attempt/)).not.toBeInTheDocument();
});

test.each(["success", "failure"])("ignores earlier %s on action or version change", async (outcome) => {
  const old = deferred();
  api.getConsole.mockReturnValueOnce(old.promise).mockResolvedValueOnce(investigationResponse("refund-2", 4));
  const view = render(<InvestigationPanel tenantId="tenant-1" actionId="refund-1" stateVersion={3} />);
  const signal = api.getConsole.mock.calls[0][1].signal as AbortSignal;
  view.rerender(<InvestigationPanel tenantId="tenant-1" actionId="refund-2" stateVersion={4} />);
  expect(signal.aborted).toBe(true);
  await screen.findByText("Inspect original attempt refund-2");
  await act(async () => { if (outcome === "success") old.resolve(investigationResponse()); else old.reject(new Error("old failure")); });
  expect(screen.queryByText("Inspect original attempt refund-1")).not.toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

test("clears loaded advice synchronously for a new version and uses the latest version", async () => {
  const next = deferred();
  api.getConsole.mockResolvedValueOnce(investigationResponse()).mockReturnValueOnce(next.promise);
  const view = render(<InvestigationPanel tenantId="tenant-1" actionId="refund-1" stateVersion={3} />);
  await screen.findByText("Inspect original attempt refund-1");
  view.rerender(<InvestigationPanel tenantId="tenant-1" actionId="refund-1" stateVersion={4} />);
  expect(screen.queryByText("Inspect original attempt refund-1")).not.toBeInTheDocument();
  await act(async () => next.resolve(investigationResponse("refund-1", 4)));
  expect(await screen.findByText("Version 4")).toBeInTheDocument();
});

test.each(["success", "failure"])("token change with identical selectors discards old %s", async (outcome) => {
  setOperatorToken("old-secret");
  const old = deferred(); const next = deferred();
  api.getConsole.mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
  render(<InvestigationPanel tenantId="tenant-1" actionId="refund-1" stateVersion={3} />);
  const signal = api.getConsole.mock.calls[0][1].signal as AbortSignal;
  act(() => setOperatorToken("new-secret"));
  expect(signal.aborted).toBe(true);
  await act(async () => { if (outcome === "success") old.resolve(investigationResponse()); else old.reject(new Error("old scope")); });
  expect(screen.queryByText("Inspect original attempt refund-1")).not.toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  await act(async () => next.resolve(investigationResponse()));
  expect(await screen.findByText("Inspect original attempt refund-1")).toBeInTheDocument();
  expect(document.body.textContent).not.toMatch(/old-secret|new-secret/);
});

test("token changes clear already loaded protected advice", async () => {
  api.getConsole.mockResolvedValueOnce(investigationResponse()).mockReturnValueOnce(new Promise(() => {}));
  render(<InvestigationPanel tenantId="tenant-1" actionId="refund-1" stateVersion={3} />);
  await screen.findByText("Inspect original attempt refund-1");
  act(() => setOperatorToken("changed-secret"));
  expect(screen.queryByText("Inspect original attempt refund-1")).not.toBeInTheDocument();
  expect(screen.getByRole("status")).toHaveTextContent("Loading investigation");
});

test("cross-tab persistent token changes clear current protected advice", async () => {
  localStorage.setItem("yuvin.operatorToken", "cross-tab-old");
  api.getConsole.mockResolvedValueOnce(investigationResponse()).mockReturnValueOnce(new Promise(() => {}));
  render(<InvestigationPanel tenantId="tenant-1" actionId="refund-1" stateVersion={3} />);
  await screen.findByText("Inspect original attempt refund-1");
  act(() => {
    localStorage.setItem("yuvin.operatorToken", "cross-tab-new");
    window.dispatchEvent(new StorageEvent("storage", { key: "yuvin.operatorToken", storageArea: localStorage }));
  });
  expect(screen.queryByText("Inspect original attempt refund-1")).not.toBeInTheDocument();
  expect(screen.getByRole("status")).toHaveTextContent("Loading investigation");
  expect(api.getConsole).toHaveBeenCalledTimes(2);
});

test("scope changes also clear previous authorization errors", async () => {
  api.getConsole.mockRejectedValueOnce({ whyItMatters: "Old authorization reason" }).mockReturnValueOnce(new Promise(() => {}));
  render(<InvestigationPanel tenantId="tenant-1" actionId="refund-1" stateVersion={3} />);
  await screen.findByText("Old authorization reason");
  act(() => setOperatorToken("replacement"));
  expect(screen.queryByText("Old authorization reason")).not.toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

test("unmount cancels pending requests without showing errors", async () => {
  const request = deferred(); api.getConsole.mockReturnValue(request.promise);
  const view = render(<InvestigationPanel tenantId="tenant-1" actionId="refund-1" stateVersion={3} />);
  const signal = api.getConsole.mock.calls[0][1].signal as AbortSignal;
  view.unmount(); expect(signal.aborted).toBe(true);
  await act(async () => request.reject(new DOMException("Aborted", "AbortError")));
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

test("fixed visible tenant rejects another tenant's response after a token switch, then accepts the new visible context", async () => {
  const next = deferred();
  api.getConsole.mockResolvedValueOnce(investigationResponse()).mockReturnValueOnce(next.promise)
    .mockResolvedValueOnce(investigationResponse("refund-1", 3, "not_configured", "tenant-2"));
  const view = render(<InvestigationPanel tenantId="tenant-1" actionId="refund-1" stateVersion={3} />);
  await screen.findByText("Inspect original attempt refund-1");
  act(() => setOperatorToken("tenant-2-token"));
  await act(async () => next.resolve(investigationResponse("refund-1", 3, "not_configured", "tenant-2")));
  expect(screen.queryByText("Inspect original attempt refund-1")).not.toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent("Investigation data is missing or invalid");
  expect(screen.getByRole("alert")).toHaveTextContent("Refresh the action cases view, then inspect again.");
  view.rerender(<InvestigationPanel tenantId="tenant-2" actionId="refund-1" stateVersion={3} />);
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(await screen.findByText("Inspect original attempt refund-1")).toBeInTheDocument();
});

test("a token changed before initial inspection cannot attach another tenant's advice", async () => {
  setOperatorToken("tenant-2-token");
  api.getConsole.mockResolvedValue(investigationResponse("refund-1", 3, "not_configured", "tenant-2"));
  render(<InvestigationPanel tenantId="tenant-1" actionId="refund-1" stateVersion={3} />);
  await act(async () => {});
  expect(screen.queryByText("Inspect original attempt refund-1")).not.toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent("Investigation data is missing or invalid");
  expect(screen.getByRole("alert")).toHaveTextContent("Refresh the action cases view, then inspect again.");
});

test.each(["", " ", "x".repeat(257), "bad\u0000tenant", undefined])("missing or invalid visible tenant prevents inspection %#", async (tenantId) => {
  api.getConsole.mockResolvedValue(investigationResponse());
  render(<InvestigationPanel tenantId={tenantId as string} actionId="refund-1" stateVersion={3} />);
  await act(async () => {});
  expect(api.getConsole).not.toHaveBeenCalled();
  expect(screen.queryByText("Inspect original attempt refund-1")).not.toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent("Visible tenant is unavailable");
});

test.each(["success", "failure"])("visible tenant alone cancels and rejects a previous %s", async (outcome) => {
  const old = deferred(); const next = deferred();
  api.getConsole.mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
  const view = render(<InvestigationPanel tenantId="tenant-1" actionId="refund-1" stateVersion={3} />);
  const signal = api.getConsole.mock.calls[0][1].signal as AbortSignal;
  view.rerender(<InvestigationPanel tenantId="tenant-2" actionId="refund-1" stateVersion={3} />);
  expect(signal.aborted).toBe(true);
  await act(async () => { if (outcome === "success") old.resolve(investigationResponse()); else old.reject(new Error("old tenant failure")); });
  expect(screen.queryByText("Inspect original attempt refund-1")).not.toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  await act(async () => next.resolve(investigationResponse("refund-1", 3, "not_configured", "tenant-2")));
  expect(await screen.findByText("Inspect original attempt refund-1")).toBeInTheDocument();
});
