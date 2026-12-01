import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "../app/router";
import { vi } from "vitest";
import { ProductShell } from "../app/ProductShell";
import { ConsoleNext } from "./ConsoleNext";

const apiMocks = vi.hoisted(() => ({
  failingPaths: new Set<string>(),
  getConsole: vi.fn(),
  postJson: vi.fn(),
}));

vi.mock("../api/client", async (importOriginal) => {
  const mod = await importOriginal<typeof import("../api/client")>();
  const envelope = (data: unknown) => ({ schema_version: "test", generated_at: "", data });

  apiMocks.getConsole.mockImplementation((path: string) => {
    if (apiMocks.failingPaths.has(path)) {
      return Promise.reject(
        new mod.ConsoleApiError(
          `Injected failure for ${path}`,
          "This panel failed closed without executing an action.",
          "Refresh only this panel.",
          false,
        ),
      );
    }
    if (path === "/api/v2/session") {
      return Promise.resolve(
        envelope({
          principal: { principal_id: "operator:1", tenant_id: "tenant-1", roles: ["authority"] },
          settings: { profile_id: "governance", surface_mode: "canonical", environment: "development" },
          console: {
            browser_path: "/console",
            command_boundary: "/api/v2/action-cases/{action_id}/commands/{command}",
            product_control_command_boundary: "/api/v2/product-control/{record_type}/commands/{command}",
          },
        }),
      );
    }
    if (path === "/api/v2/home") {
      return Promise.resolve(
        envelope({
          posture: {
            status: "needs_configuration",
            plain_reason: "Workflow packs remain blocked until evidence is complete.",
            kernel_success_rule: "Only canonical VERIFIED is displayed as successful.",
          },
          metrics: {
            action_case_count: 1,
            verified_action_case_count: 0,
            intervention_count: 1,
            false_success_projection_count: 0,
            activation_allowed_workflow_pack_count: 0,
            blocked_workflow_pack_count: 2,
          },
          readiness: { status: "not_ready", blocking_node_count: 3, reason_codes: ["release_epoch_closeout_missing"] },
        }),
      );
    }
    if (path === "/api/v2/work-queue") {
      return Promise.resolve(
        envelope({
          plain_reason: "Derived from canonical action cases.",
          intervention_cases: [
            {
              intervention_id: "intervention:a1:pending_approval",
              action_id: "a1",
              intervention_type: "approval",
              priority: "high",
              next_safe_step: "Approve, deny, or request more proof.",
              action_case: {
                headline: "stripe_refund for workspace needs approval",
                business_status: "needs_approval",
                status_label: "Needs approval",
                canonical: { state: "PENDING_APPROVAL", state_version: 3 },
                safe_command_controls: [
                  { command: "approve", requires_expected_state: "PENDING_APPROVAL", requires_expected_state_version: 3 },
                ],
              },
            },
          ],
        }),
      );
    }
    if (path === "/api/v2/action-cases") {
      return Promise.resolve(
        envelope({
          tenant_id: "tenant-1",
          action_cases: [
            {
              case_id: "a1",
              action_id: "a1",
              headline: "stripe_refund for workspace needs approval",
              business_status: "needs_approval",
              status_label: "Needs approval",
              next_safe_step: "Approve, deny, or ask for more proof.",
              quarantine: false,
              canonical: { state: "PENDING_APPROVAL", state_version: 3, state_successful: false },
              blocking_reason_codes: ["needs_approval"],
              safe_command_controls: [
                { command: "approve", requires_expected_state: "PENDING_APPROVAL", requires_expected_state_version: 3 },
              ],
            },
          ],
        }),
      );
    }
    if (path === "/api/v2/action-cases/a1/commands") {
      return Promise.resolve(
        envelope({
          command_descriptors: [
            {
              command: "approve",
              path: "/api/v2/action-cases/a1/commands/approve",
              idempotency_key: "cmd-ui-approve",
              command_descriptor: {
                schema_version: "yuvin.console_command_descriptor.v1",
                descriptor_hash: "sha256:descriptor",
                signature: "sha256:signature",
                action_id: "a1",
                command: "approve",
                idempotency_key: "cmd-ui-approve",
              },
            },
          ],
        }),
      );
    }
    if (path === "/api/v2/action-cases/a1/proof-graph") {
      return Promise.resolve(
        envelope({
          proof_graph: {
            action_id: "a1",
            canonical_state: "PENDING_APPROVAL",
            authority_ready: false,
            dispatch_ready: false,
            closure_ready: false,
            successful: false,
            proof_graph_hash: "sha256:proof-graph",
            nodes: {
              policy_decision: {
                status: "present",
                evidence_hash: "sha256:policy",
                identity: {},
                reason_code: "",
              },
              authorization_lease: {
                status: "missing",
                evidence_hash: "",
                identity: {},
                reason_code: "authorization_lease_not_recorded",
              },
              source_observation: {
                status: "missing",
                evidence_hash: "",
                identity: {},
                reason_code: "trusted_source_observation_missing",
              },
            },
          },
        }),
      );
    }
    if (path === "/api/v2/workflow-packs") {
      return Promise.resolve(
        envelope({
          activation_allowed_count: 0,
          blocked_pack_count: 1,
          workflow_packs: [
            {
              pack_id: "stripe-refund-operations",
              title: "Stripe Refund Operations",
              domain: "payments",
              qualification_tier: "sandbox",
              activation_status: "blocked",
              activation_allowed: false,
              reason_codes: ["safety_case_not_ready"],
            },
          ],
        }),
      );
    }
    if (path === "/api/v2/safety-cases") {
      return Promise.resolve(
        envelope({
          readiness: { status: "not_ready", plain_reason: "Not ready.", blocking_node_count: 1 },
          safety_cases: [
            {
              safety_case_id: "safety-case:stripe",
              workflow_pack_id: "stripe-refund-operations",
              status: "not_ready",
              activation_allowed: false,
              nodes: [
                {
                  node_id: "stripe:identity",
                  title: "Enterprise identity configured",
                  node_type: "identity",
                  status: "blocked",
                  remediation: "Configure identity.",
                  reason_codes: ["identity_provider_not_certified"],
                },
              ],
            },
          ],
        }),
      );
    }
    if (path === "/api/v2/guardrails") {
      return Promise.resolve(
        envelope({
          policies: [{ policy_id: "refund-policy", status: "draft_template", reason_codes: ["policy_tests_not_passed"] }],
          active_policies: [],
          policy_engine: "deterministic_contract_projection",
          llm_policy_authoring: "draft_only",
        }),
      );
    }
    if (path === "/api/v2/integrations") {
      return Promise.resolve(
        envelope({
          connector_bundles: [{ connector_id: "stripe", status: "requires_tenant_certification", qualification_tier: "template" }],
          evidence_sources: [
            { evidence_source_id: "stripe-source", status: "requires_binding", reason_codes: ["trusted_evidence_source_missing"] },
          ],
          outcome_verifications: [
            { outcome_verification_id: "stripe-readback", status: "requires_source_readback", reason_codes: ["outcome_verification_not_proven"] },
          ],
        }),
      );
    }
    if (path === "/api/v2/operations") {
      return Promise.resolve(
        envelope({
          runtime_posture: "local_runtime_until_deployment_topology_qualified",
          mandatory_drills: ["worker_crash", "database_failover"],
          product_control_readiness: { ready: false, blocking_node_ids: ["identity", "workers"] },
          plain_reason: "Operational certification is deployment-scoped.",
        }),
      );
    }
    if (path === "/api/v2/consequence-passports/operations") {
      return Promise.resolve(
        envelope({
          status_counts: { QUEUED: 1, CLAIMED: 0, RETRY_SCHEDULED: 1, ENVELOPE_RECORDED: 2, INTERVENTION_REQUIRED: 0 },
          oldest_pending: { created_at: "2026-08-04T00:00:00Z", age_seconds: 15 },
          envelope_count: 2,
          retry_count: 1,
          intervention_count: 0,
          reason_code_counts: { "passport.signer.transient": 1 },
          alerts: ["development_assurance_only", "unpublished_trust_bundle", "issuance_retry"],
          assurance: { level: "development", managed: false },
          action_transitioned: false,
          executed: false,
        }),
      );
    }
    if (path === "/api/v2/audit") {
      return Promise.resolve(
        envelope({
          route_inventory_hash: "sha256:routes",
          unclassified_route_count: 0,
          duplicate_route_count: 0,
          audit_export_secret_policy: "schema_allowlist_and_redaction_required",
        }),
      );
    }
    if (path === "/api/v2/readiness") {
      return Promise.resolve(
        envelope({
          readiness: {
            ready: false,
            blocking_node_ids: ["identity", "workers"],
            local_scope_only: true,
            nodes: [
              {
                node_id: "identity",
                status: "blocked",
                remediation: "Configure trusted identity.",
                reason_codes: ["identity_not_ready"],
              },
              {
                node_id: "workers",
                status: "blocked",
                remediation: "Lease durable workers.",
                reason_codes: ["workers_not_ready"],
              },
            ],
          },
        }),
      );
    }
    if (path === "/api/v2/release-qualification") {
      return Promise.resolve(
        envelope({
          release_qualification: {
            local_productization_complete: true,
            production_certification_complete: false,
            supported_scope: "local_developer_and_team_sandbox_control_plane",
            unsupported_scope: "enterprise_production_certification",
            external_blockers: ["external_security_audit_missing"],
          },
        }),
      );
    }
    if (path === "/api/v2/sdk") {
      return Promise.resolve(
        envelope({
          sdk_conformance: {
            python_proposal_sdk: "available",
            http_proposal_endpoint: "/api/v1/action-proposals",
            api_v2_command_envelope: "/api/v2/action-cases/{action_id}/commands/{command}",
            writer_capability_exposed_to_agent: false,
            external_samples_import_internal_kernel: false,
          },
        }),
      );
    }
    if (path === "/api/v2/identity") {
      return Promise.resolve(
        envelope({
          production_mode_requires_configured_provider: true,
          browser_header_authority_allowed: false,
          identity_providers: [],
        }),
      );
    }
    if (path === "/api/v2/workers") {
      return Promise.resolve(
        envelope({
          required_workers: ["outbox", "readback", "obligation", "settlement", "compensation"],
          missing_workers: ["outbox", "readback"],
          local_sqlite_worker_protocol_supported: true,
          postgres_topology_supported: false,
        }),
      );
    }
    return Promise.reject(new Error(`unexpected path ${path}`));
  });

  return {
    ...mod,
    getConsole: apiMocks.getConsole,
    postJson: apiMocks.postJson,
  };
});

beforeEach(() => {
  apiMocks.failingPaths.clear();
  apiMocks.getConsole.mockClear();
  apiMocks.postJson.mockReset();
  apiMocks.postJson.mockResolvedValue({
    schema_version: "test",
    generated_at: "",
    data: {
      canonical_command_result: {
        status: "approve_accepted",
        action: { state: "AUTHORIZED", state_successful: false },
      },
    },
  });
});

test("console renders product-first posture and queues without showing false success", async () => {
  render(
    <MemoryRouter>
      <ProductShell>
        <ConsoleNext />
      </ProductShell>
    </MemoryRouter>,
  );

  expect(await screen.findByRole("heading", { level: 1, name: "Overview" })).toBeInTheDocument();
  expect(screen.queryByText("Consequence cockpit")).not.toBeInTheDocument();
  expect(screen.queryByText("Operate from consequence cases, not kernel internals.")).not.toBeInTheDocument();
  expect(screen.queryByText("Workflow packs remain blocked until evidence is complete.")).not.toBeInTheDocument();
  expect(screen.queryByText("Source-of-truth loop")).not.toBeInTheDocument();
  expect(screen.queryByText("Only canonical VERIFIED is displayed as successful.")).not.toBeInTheDocument();
  expect(screen.getByText("False success projections")).toBeInTheDocument();
  expect(screen.getAllByText("0").length).toBeGreaterThan(0);
  expect(screen.getByText("Stripe Refund Operations")).toBeInTheDocument();
  expect(screen.getAllByText("Needs approval").length).toBeGreaterThan(0);
  expect(screen.getByRole("heading", { name: "Guardrails" })).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "Integrations" })).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "Operations" })).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "Audit" })).toBeInTheDocument();
  expect(screen.getByText("Safety DAG")).toBeInTheDocument();
  expect(screen.getByText("Production certification")).toBeInTheDocument();
  expect(screen.getByText("Proposal SDK")).toBeInTheDocument();
  expect(apiMocks.getConsole).not.toHaveBeenCalledWith("/api/v2/consequence-passports/operations");
});

test("product shell exposes focused navigation, context markers, search, and skip link", async () => {
  render(
    <MemoryRouter>
      <ProductShell>
        <div>content</div>
      </ProductShell>
    </MemoryRouter>,
  );

  const links = screen.getAllByRole("link").map((link) => link.getAttribute("href"));
  expect(links).toContain("/");
  expect(links).toContain("/work-queue");
  expect(links).toContain("/workflow-packs");
  expect(screen.queryByText("Command integrity")).not.toBeInTheDocument();
  expect(screen.queryByText("Browser is read-first")).not.toBeInTheDocument();
  expect(screen.queryByText("Commands use server-issued envelopes")).not.toBeInTheDocument();
  expect(screen.queryByText("Source-of-truth readback closes the loop")).not.toBeInTheDocument();
  expect(links).toContain("/guardrails");
  expect(links).toContain("/integrations");
  expect(links).toContain("/operations");
  expect(links).toContain("/audit");
  expect(links).toContain("/readiness");
  expect(links).toContain("/release");
  expect(links).toContain("/developer");
  expect(await screen.findByText("Command enabled")).toBeInTheDocument();
  expect(screen.getByText("env development")).toBeInTheDocument();
  expect(screen.getByText("tenant tenant-1")).toBeInTheDocument();
  expect(screen.getByText("role authority")).toBeInTheDocument();
  expect(screen.getByRole("combobox", { name: "Search product console" })).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Skip to product content" })).toHaveAttribute("href", "#product-main");
});

test("product shell mobile drawer opens, closes, and restores focus", async () => {
  render(
    <MemoryRouter>
      <ProductShell>
        <div>content</div>
      </ProductShell>
    </MemoryRouter>,
  );

  const menu = screen.getByRole("button", { name: "Menu" });
  fireEvent.click(menu);
  expect(screen.getByLabelText("Product console mobile navigation")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Close menu" }));
  await waitFor(() => expect(screen.queryByLabelText("Product console mobile navigation")).not.toBeInTheDocument());
  expect(menu).toHaveFocus();
});

test("action-case route does not fetch or fail on unrelated product endpoints", async () => {
  apiMocks.failingPaths.add("/api/v2/workflow-packs");

  render(
    <MemoryRouter>
      <ProductShell>
        <ConsoleNext focus="action_cases" />
      </ProductShell>
    </MemoryRouter>,
  );

  expect((await screen.findAllByText("stripe_refund for workspace needs approval")).length).toBeGreaterThan(0);
  expect(screen.getByRole("heading", { name: "Action cases" })).toBeInTheDocument();
  expect(screen.queryByText("Injected failure for /api/v2/workflow-packs")).not.toBeInTheDocument();
  expect(apiMocks.getConsole).not.toHaveBeenCalledWith("/api/v2/workflow-packs");
});

test("operations fetches Passport posture only while active and keeps a role denial local", async () => {
  render(
    <MemoryRouter>
      <ProductShell>
        <ConsoleNext focus="operations" />
      </ProductShell>
    </MemoryRouter>,
  );

  expect(await screen.findByRole("heading", { name: "Consequence Passport operations" })).toBeInTheDocument();
  expect(screen.getByText("development assurance only")).toBeInTheDocument();
  expect(apiMocks.getConsole).toHaveBeenCalledWith("/api/v2/consequence-passports/operations");

  apiMocks.failingPaths.add("/api/v2/consequence-passports/operations");
  render(
    <MemoryRouter>
      <ProductShell>
        <ConsoleNext focus="operations" />
      </ProductShell>
    </MemoryRouter>,
  );
  expect(await screen.findByText("Passport operations are unavailable for this principal.")).toBeInTheDocument();
});

test("home route isolates a failed panel instead of blanking the console", async () => {
  apiMocks.failingPaths.add("/api/v2/workflow-packs");

  render(
    <MemoryRouter>
      <ProductShell>
        <ConsoleNext />
      </ProductShell>
    </MemoryRouter>,
  );

  expect((await screen.findAllByText("stripe_refund for workspace needs approval")).length).toBeGreaterThan(0);
  expect(screen.getByRole("heading", { name: "Action cases" })).toBeInTheDocument();
  expect(screen.getByText("Injected failure for /api/v2/workflow-packs")).toBeInTheDocument();
  expect(screen.getByText("This panel failed closed without executing an action.")).toBeInTheDocument();
});

test("action case commands fetch server descriptors and post through the canonical envelope", async () => {
  render(
    <MemoryRouter>
      <ProductShell>
        <ConsoleNext focus="action_cases" />
      </ProductShell>
    </MemoryRouter>,
  );

  fireEvent.click(await screen.findByRole("button", { name: "Send approve command" }));

  await waitFor(() => expect(apiMocks.postJson).toHaveBeenCalled());
  expect(apiMocks.postJson).toHaveBeenCalledWith(
    "/api/v2/action-cases/a1/commands/approve",
    {
      command_descriptor: expect.objectContaining({
        schema_version: "yuvin.console_command_descriptor.v1",
        action_id: "a1",
        command: "approve",
      }),
    },
    { headers: { "Idempotency-Key": "cmd-ui-approve" } },
  );
  expect(await screen.findByText("AUTHORIZED")).toBeInTheDocument();
  expect(screen.getByText("approve_accepted; this is not completion until canonical VERIFIED.")).toBeInTheDocument();
  expect(screen.getByText(/approve command accepted for action a1/i)).toBeInTheDocument();
});

test("action case exposes a fail-closed authority and reality proof graph", async () => {
  render(
    <MemoryRouter>
      <ProductShell>
        <ConsoleNext focus="action_cases" />
      </ProductShell>
    </MemoryRouter>,
  );

  fireEvent.click(await screen.findByRole("button", { name: "Why authorized?" }));

  expect(await screen.findByRole("heading", { name: "Why this action is authorized" })).toBeInTheDocument();
  expect(screen.getByText("authorization lease")).toBeInTheDocument();
  expect(screen.getByText("trusted_source_observation_missing")).toBeInTheDocument();
  expect(screen.getByText("not successful")).toBeInTheDocument();
});
