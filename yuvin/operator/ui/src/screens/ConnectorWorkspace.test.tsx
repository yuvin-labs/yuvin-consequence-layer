import { render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "../app/router";
import { vi } from "vitest";
import { ConnectorWorkspace } from "./ConnectorWorkspace";

const api = vi.hoisted(() => ({ getConsole: vi.fn() }));

vi.mock("../api/client", async (importOriginal) => {
  const original = await importOriginal<typeof import("../api/client")>();
  return { ...original, getConsole: api.getConsole };
});

const summary = (connectorId: "github" | "stripe") => ({
  connector_id: connectorId,
  display_name: connectorId === "github" ? "GitHub" : "Stripe",
  provider: connectorId === "github" ? "GitHub" : "Stripe",
  category: connectorId === "github" ? "software_delivery" : "payments_and_billing",
  summary: connectorId === "github" ? "Governed repository consequences." : "Governed payment consequences.",
  mode: connectorId === "github" ? "sandbox_and_repository_scoped" : "test_mode_only",
  status: "partially_qualified",
  risk_tier: "critical",
  action_count: connectorId === "github" ? 2 : 1,
  externally_qualified_action_count: 0,
  external_campaign_action_count: connectorId === "github" ? 2 : 1,
  full_matrix_qualified_action_count: 0,
  required_matrix_dimension_count: 13,
  external_sandbox_functional_action_count: connectorId === "github" ? 2 : 1,
  implementation_verified_action_count: connectorId === "github" ? 2 : 1,
  action_groups: [
    { group_id: "core", label: connectorId === "github" ? "Repository controls" : "Payments and disputes", action_count: 1 },
  ],
  external_blockers: ["independent security assessment is not complete"],
  connection: {
    credential_authority: "server_managed_secret_reference",
    credential_value_exposed: false,
    active_bundle: false,
    active_bundle_release_hash: "",
    environment_id: "",
  },
  webhook: connectorId === "stripe"
    ? {
        supported: true,
        ingress_path: "/api/v2/connectors/stripe/webhooks/{endpoint_id}",
        signature_verified: true,
        durable_before_acknowledgement: true,
        business_effect_count: 0,
      }
    : { supported: false, reason: "No GitHub webhook ingress is claimed." },
  descriptor_hash: `sha256:${connectorId}`,
});

beforeEach(() => {
  api.getConsole.mockReset();
  api.getConsole.mockImplementation((path: string) => {
    if (path === "/api/v2/connectors") {
      return Promise.resolve({
        schema_version: "test",
        generated_at: "",
        data: {
          built_in_connectors: [summary("github"), summary("stripe")],
          active_connector_bundles: [],
          durable_authority_configured: true,
          environment: "development",
        },
      });
    }
    const connectorId = path.endsWith("/stripe") ? "stripe" : "github";
    const connector = summary(connectorId);
    return Promise.resolve({
      schema_version: "test",
      generated_at: "",
      data: {
        built_in_connector: {
          ...connector,
          schema_version: "yuvin.console.connector_detail.v1",
          actions: [
            {
              action_type: connectorId === "stripe" ? "payout.create" : "branch_protection.update",
              group_id: "core",
              risk_tier: "critical",
              approval_required: true,
              effect_bearing: true,
              readback_required: true,
              qualification_status: connectorId === "stripe" ? "implementation_verified" : "external_campaign_observed",
              external_campaign_observed: connectorId === "github",
              required_matrix_dimensions: [
                "golden_path",
                "duplicate_command",
                "lost_response",
                "timeout_before_provider",
                "timeout_after_provider",
                "partial_effect",
                "webhook_replay_reorder",
                "credential_expiry",
                "revocation_race",
                "worker_crash",
                "source_outage",
                "compensation",
                "irreversible_effect",
              ],
              matrix_passed_dimension_count: 0,
              full_matrix_qualified: false,
              runtime_authority_status: "blocked",
              connector_release_id: "release@1",
              evidence_requirement_ids: ["source_identity"],
              contract_hash: "sha256:contract",
            },
          ],
          qualification: { production_certified: false },
          documentation: [
            { title: "Package overview", path: `core/universal/agent_os/connector/${connectorId}/README.md` },
            { title: "Security", path: `core/universal/agent_os/connector/${connectorId}/docs/SECURITY.md` },
          ],
          console_capabilities: ["inspect_action_contracts"],
          manifest_hash: "sha256:manifest",
        },
        active_connector_bundle: null,
        environment: "development",
      },
    });
  });
});

test("connector directory distinguishes external campaigns from full qualification", async () => {
  render(
    <MemoryRouter initialEntries={["/integrations"]}>
      <Routes>
        <Route path="/integrations" element={<ConnectorWorkspace />} />
      </Routes>
    </MemoryRouter>,
  );

  expect(await screen.findByRole("heading", { name: "Built-in connectors" })).toBeInTheDocument();
  expect(screen.getByRole("heading", { level: 1, name: "Connectors" })).toBeInTheDocument();
  expect(screen.queryByText("Governed integrations")).not.toBeInTheDocument();
  expect(screen.queryByText("Connect agents to consequences, not raw provider power.")).not.toBeInTheDocument();
  expect(screen.queryByText("Provider packages shipped with Yuvin and projected from their runtime contracts.")).not.toBeInTheDocument();
  expect(screen.getByText("0 of 2 actions pass the full matrix")).toBeInTheDocument();
  expect(screen.getByText("0 of 1 actions pass the full matrix")).toBeInTheDocument();
  expect(screen.getByText("2 externally exercised")).toBeInTheDocument();
  expect(screen.getByText("1 externally exercised")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: /Inspect GitHub/ })).toHaveAttribute("href", "/integrations/github");
  expect(screen.getByRole("link", { name: /Inspect Stripe/ })).toHaveAttribute("href", "/integrations/stripe");
  expect(screen.queryByText(/sk_test_/i)).not.toBeInTheDocument();
});

test("stripe connector detail exposes contracts, durable webhook posture, and honest blockers", async () => {
  render(
    <MemoryRouter initialEntries={["/integrations/stripe"]}>
      <Routes>
        <Route path="/integrations/:connectorId" element={<ConnectorWorkspace />} />
      </Routes>
    </MemoryRouter>,
  );

  expect(await screen.findByRole("heading", { level: 1, name: "Stripe" })).toBeInTheDocument();
  expect(screen.queryByText("Stripe governance package")).not.toBeInTheDocument();
  expect(screen.queryByText("payments and billing")).not.toBeInTheDocument();
  expect(screen.getAllByText("1").length).toBeGreaterThan(0);
  expect(screen.getByText("payout.create")).toBeInTheDocument();
  expect(screen.getByText("implementation verified")).toBeInTheDocument();
  expect(screen.getByText("Durable before acknowledgement")).toBeInTheDocument();
  expect(screen.getByText("independent security assessment is not complete")).toBeInTheDocument();
  expect(screen.getByText("core/universal/agent_os/connector/stripe/docs/SECURITY.md")).toBeInTheDocument();
  expect(screen.queryByText("production certified")).not.toBeInTheDocument();
});
