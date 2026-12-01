import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "./router";
import { vi } from "vitest";
import { App } from "./App";

vi.mock("../api/client", async (importOriginal) => {
  const mod = await importOriginal<typeof import("../api/client")>();
  return {
    ...mod,
    getConsole: vi.fn().mockResolvedValue({
      schema_version: "yuvin.console.overview.v1",
      generated_at: "",
      data: { system: { status: "operating", runtime_mode: "dev", plain_reason: "" } },
    }),
  };
});

test("app renders", () => {
  render(
    <MemoryRouter>
      <App />
    </MemoryRouter>,
  );
  expect(screen.getByRole("link", { name: "Action cases" })).toBeInTheDocument();
  expect(screen.getByText("No console command has been sent in this session.")).toBeInTheDocument();
});
