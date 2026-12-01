import { fireEvent, render, screen } from "@testing-library/react";
import { vi } from "vitest";
import { ConsoleApiError } from "../api/client";
import { ActionStateBadge } from "./ActionStateBadge";
import { ActionSummaryPanel } from "./ActionSummary";
import { ConsequenceRail } from "./ConsequenceRail";
import { Drawer } from "./Drawer";
import { ErrorState } from "./ErrorState";
import { StatusChip } from "./StatusChip";

test("StatusChip maps known statuses to labeled tones", () => {
  render(<StatusChip status="readback_verified" />);
  expect(screen.getByText("Verified by readback")).toBeInTheDocument();
});

test("StatusChip shows unknown statuses verbatim in neutral tone", () => {
  render(<StatusChip status="weird_new_state" />);
  expect(screen.getByText("weird_new_state")).toBeInTheDocument();
});

test("ActionStateBadge reserves success semantics for VERIFIED only", () => {
  render(
    <div>
      <ActionStateBadge state="AUTHORIZED" />
      <ActionStateBadge state="COMPENSATED" />
      <ActionStateBadge state="VERIFIED" />
    </div>,
  );
  expect(screen.getByText("Authorized, not complete")).toHaveAttribute("data-successful", "false");
  expect(screen.getByText("Compensated")).toHaveAttribute("data-successful", "false");
  expect(screen.getByText("Completed")).toHaveAttribute("data-successful", "true");
});

test("ActionStateBadge fails closed for non-canonical completed text", () => {
  render(<ActionStateBadge state="completed" />);
  expect(screen.getByText("Needs review")).toHaveAttribute("data-tone", "warning");
  expect(screen.getByLabelText(/not successful/i)).toBeInTheDocument();
});

test("ActionSummaryPanel keeps mixed action outcomes visible", () => {
  render(
    <ActionSummaryPanel
      summary={{
        action_count: 2,
        verified_count: 1,
        pending_count: 1,
        intervention_required: false,
        all_required_verified: false,
        actions: [
          { action_id: "a1", action_type: "create_issue", state: "VERIFIED", state_version: 5 },
          { action_id: "a2", action_type: "notify_owner", state: "PENDING_APPROVAL", state_version: 3 },
        ],
      }}
    />,
  );
  expect(screen.getByText("Pending 1/2")).toBeInTheDocument();
  expect(screen.getAllByText("Completed")[0]).toHaveAttribute("data-successful", "true");
  expect(screen.getAllByText("Pending approval")[0]).toHaveAttribute("data-successful", "false");
  expect(screen.getByText("all required verified: no")).toBeInTheDocument();
});

test("ErrorState renders all four operator parts", () => {
  const err = new ConsoleApiError("What happened.", "Why it matters.", "Do this next.", false);
  render(<ErrorState error={err} />);
  expect(screen.getByText("What happened.")).toBeInTheDocument();
  expect(screen.getByText("Why it matters.")).toBeInTheDocument();
  expect(screen.getByText("Do this next.")).toBeInTheDocument();
  expect(screen.getByText(/No action was executed/i)).toBeInTheDocument();
});

test("ConsequenceRail renders 9 stops with blocked detail", () => {
  const stops = [
    { key: "task", label: "Task", state: "done" as const, detail: "" },
    { key: "memory", label: "Memory", state: "done" as const, detail: "" },
    { key: "agents", label: "Agents", state: "done" as const, detail: "" },
    { key: "proposal", label: "Proposal", state: "done" as const, detail: "" },
    { key: "proof", label: "Proof", state: "done" as const, detail: "" },
    { key: "authority", label: "Authority", state: "blocked" as const, detail: "No valid approval receipt." },
    { key: "commit", label: "Commit", state: "pending" as const, detail: "" },
    { key: "readback", label: "Readback", state: "pending" as const, detail: "" },
    { key: "receipts", label: "Receipts", state: "done" as const, detail: "" },
  ];
  render(<ConsequenceRail stops={stops} />);
  expect(screen.getAllByTestId("rail-stop")).toHaveLength(9);
  expect(screen.getByText("No valid approval receipt.")).toBeInTheDocument();
});

test("Drawer downloads inspect data as a named JSON file", async () => {
  Object.defineProperty(URL, "createObjectURL", { configurable: true, value: vi.fn() });
  Object.defineProperty(URL, "revokeObjectURL", { configurable: true, value: vi.fn() });
  const createObjectURL = vi.mocked(URL.createObjectURL).mockReturnValue("blob:receipt-detail");
  const revokeObjectURL = vi.mocked(URL.revokeObjectURL).mockImplementation(() => {});
  const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  const realCreateElement = document.createElement.bind(document);
  const createdAnchor: { current: HTMLAnchorElement | null } = { current: null };
  vi.spyOn(document, "createElement").mockImplementation((tagName: string, options?: ElementCreationOptions) => {
    const element = realCreateElement(tagName, options);
    if (tagName.toLowerCase() === "a") createdAnchor.current = element as HTMLAnchorElement;
    return element;
  });

  render(
    <Drawer open onClose={() => undefined} title="Receipt Detail" inspect={{ receipt_id: "r-1", status: "blocked" }}>
      <div>Receipt body</div>
    </Drawer>,
  );

  fireEvent.click(screen.getByRole("button", { name: "Download JSON" }));

  expect(createObjectURL).toHaveBeenCalledTimes(1);
  const blob = createObjectURL.mock.calls[0][0] as Blob;
  const text = await new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(reader.error);
    reader.readAsText(blob);
  });
  expect(text).toContain('"receipt_id": "r-1"');
  expect(createdAnchor.current?.download).toBe("receipt-detail.json");
  expect(createdAnchor.current?.href).toBe("blob:receipt-detail");
  expect(click).toHaveBeenCalledTimes(1);
  expect(revokeObjectURL).toHaveBeenCalledWith("blob:receipt-detail");
});
