import { defineConfig, devices } from "@playwright/test";
import { tmpdir } from "node:os";
import { join } from "node:path";

const pythonCommand =
  process.env.YUVIN_PYTHON_COMMAND ??
  (process.platform === "win32" ? "py -3" : "python");
const stateRoot =
  process.env.YUVIN_E2E_STATE_DIR ??
  join(tmpdir(), `yuvin-playwright-${process.pid}`);
const operatorToken =
  process.env.YUVIN_E2E_OPERATOR_TOKEN ?? "yuvin-playwright-e2e-only";

export default defineConfig({
  testDir: "./e2e",
  timeout: 30000,
  expect: { timeout: 10000 },
  reporter: [["list"]],
  webServer: {
    command: `${pythonCommand} -m uvicorn yuvin.app:create_yuvin_app --factory --port 8799`,
    cwd: "../../..",
    port: 8799,
    reuseExistingServer: false,
    timeout: 120000,
    env: {
      YUVIN_STATE_DIR: stateRoot,
      YUVIN_TRUSTED_OPERATOR_TOKEN: operatorToken,
      YUVIN_TRUSTED_OPERATOR_ROLES: "passport_viewer",
    },
  },
  use: {
    baseURL: "http://127.0.0.1:8799",
    extraHTTPHeaders: { "x-yuvin-operator-token": operatorToken },
    trace: "retain-on-failure",
  },
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"] },
    },
  ],
});
