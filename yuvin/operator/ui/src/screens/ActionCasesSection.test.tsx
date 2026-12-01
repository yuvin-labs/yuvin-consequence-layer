import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "../app/router";
import { setOperatorToken } from "../app/operator";
import { ActionCasesSection, type ActionCasePayload } from "./ActionCasesSection";

const apiMocks = vi.hoisted(() => ({
  getConsole: vi.fn(),
  postJson: vi.fn(),
  downloadConsoleJson: vi.fn(),
}));

vi.mock("../api/client", async () => {
  const original = await vi.importActual<typeof import("../api/client")>(
    "../api/client",
  );
  return {
    ...original,
    getConsole: apiMocks.getConsole,
    postJson: apiMocks.postJson,
    downloadConsoleJson: apiMocks.downloadConsoleJson,
  };
});

const proposedPayload: ActionCasePayload = {
  tenant_id: "probe-tenant",
  action_cases: [
    {
      case_id: "refund-1",
      action_id: "refund-1",
      headline: "issue_refund for workspace-1",
      business_status: "proposal_received",
      status_label: "Action proposal received",
      next_safe_step: "Supply trusted evidence handles.",
      quarantine: false,
      canonical: {
        state: "PROPOSED",
        state_version: 1,
        state_successful: false,
      },
      blocking_reason_codes: ["trusted_evidence_required"],
      safe_command_controls: [
        {
          command: "admit_evidence",
          requires_expected_state: "PROPOSED",
          requires_expected_state_version: 1,
        },
        {
          command: "cancel",
          requires_expected_state: "PROPOSED",
          requires_expected_state_version: 1,
        },
      ],
    },
  ],
};

const verifiedPayload: ActionCasePayload = {
  tenant_id: "probe-tenant",
  action_cases: [
    {
      ...proposedPayload.action_cases[0],
      canonical: { state: "VERIFIED", state_version: 8, state_successful: true },
      safe_command_controls: [],
    },
  ],
};

function inspectionResponse(version = 1, tenant = "probe-tenant") {
  const identity = { case_id: "case:refund-1", tenant_id: tenant, action_id: "refund-1", connector_id: "unknown", action_type: "issue_refund",
    canonical_state: "PROPOSED", state_version: version, as_of: "2026-10-13T12:00:00Z" };
  return { schema_version: "yuvin.api.v2.investigation.v1", generated_at: identity.as_of, data: {
    case: { ...identity, observations: [], deadline_at: null },
    decision: { ...identity, strategy: "runbook", recommended_step: { step_id: "inspect_evidence", label: "Inspect trusted evidence", reason_code: "evidence_required" },
      eligible_alternatives: [], reason_codes: [], unresolved_questions: [], retry_new_effect_blocked: false, model_status: "not_configured",
      advisory_only: true, can_authorize: false, can_execute: false, can_verify: false }, read_only: true, writer: "none" } };
}

test("investigation is lazy, accessible inline advice and follows latest payload version", async () => {
  apiMocks.getConsole.mockResolvedValueOnce(inspectionResponse()).mockResolvedValueOnce(inspectionResponse(2));
  const onChanged = vi.fn();
  const view = render(<MemoryRouter><ActionCasesSection payload={proposedPayload} onChanged={onChanged} /></MemoryRouter>);
  const control = screen.getByRole("button", { name: "Inspect investigation" });
  expect(control).toHaveAttribute("aria-expanded", "false");
  expect(apiMocks.getConsole).not.toHaveBeenCalled();
  fireEvent.click(control);
  expect(await screen.findByText("Version 1")).toBeInTheDocument();
  expect(control).toHaveAttribute("aria-expanded", "true");
  expect(screen.getByText("No observations are available. Absence is not a no-effect witness.")).toBeInTheDocument();
  const latest = { ...proposedPayload, action_cases: [{ ...proposedPayload.action_cases[0], canonical: { ...proposedPayload.action_cases[0].canonical, state_version: 2 } }] };
  view.rerender(<MemoryRouter><ActionCasesSection payload={latest} onChanged={onChanged} /></MemoryRouter>);
  expect(screen.queryByText("Version 1")).not.toBeInTheDocument();
  expect(await screen.findByText("Version 2")).toBeInTheDocument();
  expect(apiMocks.postJson).not.toHaveBeenCalled(); expect(onChanged).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Close investigation" }));
  expect(control).toHaveFocus(); expect(control).toHaveAttribute("aria-expanded", "false");
  expect(screen.queryByRole("heading", { name: "Investigation advice" })).not.toBeInTheDocument();
});

test.each(["success", "failure"])("visible tenant changes cancel inspection and reject an old %s", async (outcome) => {
  let resolve!: (value: unknown) => void; let reject!: (reason: unknown) => void;
  const old = new Promise((yes, no) => { resolve = yes; reject = no; });
  apiMocks.getConsole.mockReturnValueOnce(old).mockResolvedValueOnce(inspectionResponse(1, "other-tenant"));
  const view = render(<MemoryRouter><ActionCasesSection payload={proposedPayload} onChanged={vi.fn()} /></MemoryRouter>);
  fireEvent.click(screen.getByRole("button", { name: "Inspect investigation" }));
  const signal = apiMocks.getConsole.mock.calls[0][1].signal as AbortSignal;
  view.rerender(<MemoryRouter><ActionCasesSection payload={{ ...proposedPayload, tenant_id: "other-tenant" }} onChanged={vi.fn()} /></MemoryRouter>);
  expect(signal.aborted).toBe(true);
  expect(screen.queryByRole("heading", { name: "Investigation advice" })).not.toBeInTheDocument();
  await act(async () => { if (outcome === "success") resolve(inspectionResponse()); else reject(new Error("old tenant error")); });
  expect(screen.queryByText("Inspect trusted evidence")).not.toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Inspect investigation" }));
  expect(await screen.findByText("Inspect trusted evidence")).toBeInTheDocument();
});

beforeEach(() => {
  sessionStorage.clear(); localStorage.clear();
  apiMocks.getConsole.mockReset().mockResolvedValue({
    data: {
      command_descriptors: [
        {
          command: "admit_evidence",
          path: "/api/v2/action-cases/refund-1/commands/admit_evidence",
          idempotency_key: "admit-refund-1",
          command_descriptor: {
            schema_version: "yuvin.console_command_descriptor.v1",
            action_id: "refund-1",
            command: "admit_evidence",
          },
        },
      ],
    },
  });
  apiMocks.postJson.mockReset().mockResolvedValue({
    data: {
      canonical_command_result: {
        status: "evidence_admitted",
        action: { state: "EVIDENCE_VERIFIED", state_successful: false },
      },
    },
  });
  apiMocks.downloadConsoleJson.mockReset();
});

test.each(["before inspection", "after inspection"])("fixed visible tenant refuses another tenant's advice after token change %s", async (timing) => {
  const other = inspectionResponse(1, "other-tenant");
  other.data.decision.recommended_step.label = "Inspect other tenant evidence";
  apiMocks.getConsole.mockReset();
  if (timing === "after inspection") apiMocks.getConsole.mockResolvedValueOnce(inspectionResponse());
  apiMocks.getConsole.mockResolvedValueOnce(other).mockResolvedValueOnce(other);
  const view = render(<MemoryRouter><ActionCasesSection payload={proposedPayload} onChanged={vi.fn()} /></MemoryRouter>);
  if (timing === "after inspection") {
    fireEvent.click(screen.getByRole("button", { name: "Inspect investigation" }));
    await screen.findByText("Inspect trusted evidence");
  }
  act(() => setOperatorToken("other-tenant-token"));
  if (timing === "before inspection") fireEvent.click(screen.getByRole("button", { name: "Inspect investigation" }));
  await act(async () => {});
  expect(screen.queryByText("Inspect other tenant evidence")).not.toBeInTheDocument();
  expect(screen.queryByText("Inspect trusted evidence")).not.toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent("Investigation data is missing or invalid");
  expect(screen.getByRole("alert")).toHaveTextContent("Refresh the action cases view, then inspect again.");
  view.rerender(<MemoryRouter><ActionCasesSection payload={{ ...proposedPayload, tenant_id: "other-tenant" }} onChanged={vi.fn()} /></MemoryRouter>);
  fireEvent.click(screen.getByRole("button", { name: "Inspect investigation" }));
  expect(await screen.findByText("Inspect other tenant evidence")).toBeInTheDocument();
});

test("an action-case payload without a visible tenant cannot request investigation advice", async () => {
  apiMocks.getConsole.mockResolvedValue(inspectionResponse());
  render(<MemoryRouter><ActionCasesSection payload={{ ...proposedPayload, tenant_id: "" }} onChanged={vi.fn()} /></MemoryRouter>);
  fireEvent.click(screen.getByRole("button", { name: "Inspect investigation" }));
  await act(async () => {});
  expect(apiMocks.getConsole).not.toHaveBeenCalled();
  expect(screen.queryByText("Inspect trusted evidence")).not.toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent("Visible tenant is unavailable");
});

test("empty action cases name the trusted tenant without claiming global emptiness", () => {
  render(
    <MemoryRouter>
      <ActionCasesSection
        payload={{
          tenant_id: "probe-tenant",
          action_cases: [],
          empty_state: {
            empty: true,
            title: "No action cases for tenant probe-tenant",
            plain_reason:
              "No canonical action cases are visible to tenant probe-tenant; this does not assert that other tenants have no actions.",
          },
        }}
        onChanged={vi.fn()}
      />
    </MemoryRouter>,
  );

  expect(
    screen.getByText("No action cases for tenant probe-tenant"),
  ).toBeInTheDocument();
  expect(screen.getByText(/does not assert that other tenants/i)).toBeInTheDocument();
});

test("an action with no permitted commands explains the role boundary", () => {
  render(
    <MemoryRouter>
      <ActionCasesSection
        payload={{
          ...proposedPayload,
          action_cases: [
            {
              ...proposedPayload.action_cases[0],
              safe_command_controls: [],
            },
          ],
        }}
        onChanged={vi.fn()}
      />
    </MemoryRouter>,
  );

  expect(
    screen.getByText("No action commands are available for your role."),
  ).toBeInTheDocument();
  expect(screen.queryByText("None")).not.toBeInTheDocument();
});

test("a proposed action admits only explicit trusted evidence handles through a server descriptor", async () => {
  const onChanged = vi.fn();
  render(
    <MemoryRouter>
      <ActionCasesSection payload={proposedPayload} onChanged={onChanged} />
    </MemoryRouter>,
  );

  fireEvent.change(screen.getByLabelText("Trusted evidence handles"), {
    target: { value: "stripe-source:evt-1\nstripe-ledger:txn-2" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Admit trusted evidence" }));

  await waitFor(() => expect(apiMocks.postJson).toHaveBeenCalled());
  expect(apiMocks.postJson).toHaveBeenCalledWith(
    "/api/v2/action-cases/refund-1/commands/admit_evidence",
    {
      command_descriptor: expect.objectContaining({
        action_id: "refund-1",
        command: "admit_evidence",
      }),
      evidence_refs: ["stripe-source:evt-1", "stripe-ledger:txn-2"],
    },
    { headers: { "Idempotency-Key": "admit-refund-1" } },
  );
  expect(await screen.findByText("EVIDENCE_VERIFIED")).toBeInTheDocument();
  expect(onChanged).toHaveBeenCalledOnce();
});

test("proof graph keeps memory context visibly separate from authority and execution", async () => {
  apiMocks.getConsole.mockResolvedValueOnce({
    data: {
      proof_graph: {
        action_id: "refund-1",
        canonical_state: "PROPOSED",
        authority_ready: false,
        dispatch_ready: false,
        closure_ready: false,
        successful: false,
        proof_graph_hash: "sha256:proof",
        nodes: {
          memory_assessment: {
            status: "complete",
            evidence_hash: "sha256:assessment",
            identity: { candidate_count: 1 },
            reason_code: "fresh_source_verification_required",
            rail: "epistemic",
            verification_level: "advisory",
            can_authorize: false,
            can_execute: false,
            satisfies_required_evidence: false,
          },
          policy_decision: {
            status: "present",
            evidence_hash: "sha256:policy",
            identity: {},
            reason_code: "",
            rail: "authority",
          },
          source_observation: {
            status: "missing",
            evidence_hash: "",
            identity: {},
            reason_code: "trusted_source_observation_missing",
            rail: "reality",
          },
        },
      },
    },
  });
  render(
    <MemoryRouter>
      <ActionCasesSection payload={proposedPayload} onChanged={vi.fn()} />
    </MemoryRouter>,
  );

  fireEvent.click(screen.getByRole("button", { name: "Why authorized?" }));

  expect(await screen.findByText("Context and source checks")).toBeInTheDocument();
  expect(screen.getByText("Authority")).toBeInTheDocument();
  expect(screen.getByText("Execution and source readback")).toBeInTheDocument();
  expect(screen.getByText(/cannot authorize, execute, or satisfy required evidence/i)).toBeInTheDocument();
});

test("a verified action fetches Passport state only after inspection and labels development proof honestly", async () => {
  apiMocks.getConsole.mockResolvedValueOnce({
    data: {
      canonical: { state: "VERIFIED", state_version: 8 },
      passport: {
        availability: "available",
        intent: { intent_id: "intent-1", status: "ENVELOPE_RECORDED" },
        envelope: { available: true, self_verified_at: "2026-08-04T00:00:00Z", key_status: "development_key" },
        assurance: { level: "development", managed: false },
        action_transitioned: false,
      },
    },
  });
  render(
    <MemoryRouter>
      <ActionCasesSection payload={verifiedPayload} onChanged={vi.fn()} />
    </MemoryRouter>,
  );

  expect(apiMocks.getConsole).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Inspect Passport" }));

  await screen.findByText("Development signature only");
  expect(apiMocks.getConsole).toHaveBeenCalledWith(
    "/api/v2/action-cases/refund-1/consequence-passport",
  );
  expect(screen.getByText(/does not change action success/i)).toBeInTheDocument();
  expect(screen.getByText(/not managed proof/i)).toBeInTheDocument();
});

test("a verified action queues Passport issuance with only canonical selectors", async () => {
  const onChanged = vi.fn();
  apiMocks.getConsole.mockResolvedValueOnce({
    data: {
      canonical: { state: "VERIFIED", state_version: 8 },
      passport: {
        availability: "not_requested",
        intent: null,
        envelope: { available: false, key_status: "unavailable" },
        assurance: { level: "development", managed: false },
        action_transitioned: false,
      },
    },
  });
  render(
    <MemoryRouter>
      <ActionCasesSection payload={verifiedPayload} onChanged={onChanged} />
    </MemoryRouter>,
  );

  fireEvent.click(screen.getByRole("button", { name: "Inspect Passport" }));
  fireEvent.click(await screen.findByRole("button", { name: "Queue Passport issuance" }));

  await waitFor(() => expect(apiMocks.postJson).toHaveBeenCalled());
  const [path, selectors] = apiMocks.postJson.mock.calls[0] as [string, Record<string, unknown>];
  expect(path).toBe("/api/v2/consequence-passports/issuance");
  expect(selectors.action_id).toBe("refund-1");
  expect(selectors.expected_state_version).toBe(8);
  expect(selectors.command_id).toMatch(/^passport-ui-refund-1-[A-Za-z0-9]+$/);
  expect(Object.keys(selectors).sort()).toEqual(["action_id", "command_id", "expected_state_version"]);
  expect(await screen.findByText("Passport issuance is queued. It does not change action success.")).toBeInTheDocument();
  expect(onChanged).toHaveBeenCalledOnce();
});

test("Passport export stays authenticated locally and its copied verification template contains no trust material", async () => {
  const createObjectUrl = vi.fn(() => "blob:passport");
  const revokeObjectUrl = vi.fn();
  const anchorClick = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
  Object.defineProperty(URL, "createObjectURL", { configurable: true, value: createObjectUrl });
  Object.defineProperty(URL, "revokeObjectURL", { configurable: true, value: revokeObjectUrl });
  const writeText = vi.fn().mockResolvedValue(undefined);
  Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText } });
  apiMocks.getConsole.mockResolvedValueOnce({
    data: {
      canonical: { state: "VERIFIED", state_version: 8 },
      passport: {
        availability: "available",
        intent: { intent_id: "intent-1", status: "ENVELOPE_RECORDED" },
        envelope: { available: true, self_verified_at: "2026-08-04T00:00:00Z", key_status: "development_key" },
        assurance: { level: "development", managed: false },
        action_transitioned: false,
      },
    },
  });
  apiMocks.downloadConsoleJson.mockResolvedValue({ envelope_id: "env-1" });
  render(
    <MemoryRouter>
      <ActionCasesSection payload={verifiedPayload} onChanged={vi.fn()} />
    </MemoryRouter>,
  );

  fireEvent.click(screen.getByRole("button", { name: "Inspect Passport" }));
  fireEvent.click(await screen.findByRole("button", { name: "Download immutable JSON" }));
  await waitFor(() => expect(apiMocks.downloadConsoleJson).toHaveBeenCalledWith("/api/v2/consequence-passports/intent-1/download"));
  expect(createObjectUrl).toHaveBeenCalledOnce();
  expect(anchorClick).toHaveBeenCalledOnce();
  fireEvent.click(screen.getByRole("button", { name: "Copy verify command" }));
  await waitFor(() => expect(writeText).toHaveBeenCalled());
  const template = writeText.mock.calls[0][0] as string;
  expect(template).toBe("yuvin-passport verify --trust-bundle <pinned-trust-bundle.json> --passport <downloaded-passport.json>");
  expect(template).not.toMatch(/operator-secret|private|key_id|token|[A-Za-z]:\\/i);
});

test("Passport inspection and issuance display trusted 403 and 503 reasons without false success", async () => {
  const { ConsoleApiError } = await import("../api/client");
  apiMocks.getConsole.mockRejectedValueOnce(
    new ConsoleApiError("passport_role_required", "A Passport viewer role is required for this tenant.", "Ask an administrator.", false),
  );
  apiMocks.getConsole.mockResolvedValueOnce({
    data: {
      canonical: { state: "VERIFIED", state_version: 8 },
      passport: {
        availability: "not_requested",
        intent: null,
        envelope: { available: false, key_status: "unavailable" },
        assurance: { level: "development", managed: false },
        action_transitioned: false,
      },
    },
  });
  apiMocks.postJson.mockRejectedValueOnce(
    new ConsoleApiError("passport_service_unavailable", "Passport issuance is unavailable until PostgreSQL parity is implemented.", "Do not retry as an action command.", false),
  );
  render(
    <MemoryRouter>
      <ActionCasesSection payload={verifiedPayload} onChanged={vi.fn()} />
    </MemoryRouter>,
  );

  fireEvent.click(screen.getByRole("button", { name: "Inspect Passport" }));
  expect(await screen.findByText("A Passport viewer role is required for this tenant.")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Inspect Passport" }));
  fireEvent.click(await screen.findByRole("button", { name: "Queue Passport issuance" }));
  expect(await screen.findByText("Passport issuance is unavailable until PostgreSQL parity is implemented.")).toBeInTheDocument();
  expect(screen.queryByText("Passport issuance is queued. It does not change action success.")).not.toBeInTheDocument();
});
