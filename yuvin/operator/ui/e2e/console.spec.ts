import {
  expect,
  request as playwrightRequest,
  test,
  type Page,
} from "@playwright/test";

const ROUTES = [
  ["/console", "Overview"],
  ["/console/work-queue", "Work queue"],
  ["/console/action-cases", "Action cases"],
  ["/console/workflow-packs", "Workflow packs"],
  ["/console/guardrails", "Guardrails"],
  ["/console/integrations", "Connectors"],
  ["/console/integrations/github", "GitHub Issues"],
  ["/console/integrations/stripe", "Stripe Refunds"],
  ["/console/operations", "Operations"],
  ["/console/audit", "Audit"],
  ["/console/readiness", "Readiness"],
  ["/console/release", "Release scope"],
  ["/console/developer", "SDK"],
] as const;

const VIEWPORTS = [
  { name: "mobile-360x800", width: 360, height: 800 },
  { name: "mobile-390x844", width: 390, height: 844 },
  { name: "tablet-768x1024", width: 768, height: 1024 },
  { name: "desktop-1280x720", width: 1280, height: 720 },
  { name: "desktop-1440x900", width: 1440, height: 900 },
  { name: "desktop-1920x1080", width: 1920, height: 1080 },
] as const;

function watchErrors(page: Page) {
  const errors: string[] = [];
  page.on("console", (message) => {
    if (message.type() === "error") {
      errors.push(message.text());
    }
  });
  page.on("pageerror", (error) => {
    errors.push(error.message);
  });
  return errors;
}

test("all console routes render honestly without browser errors", async ({ page }) => {
  const errors = watchErrors(page);

  for (const [path, heading] of ROUTES) {
    await page.goto(path);
    await expect(
      page.getByRole("heading", { name: heading, exact: true }),
    ).toBeVisible();
  }

  expect(errors).toEqual([]);
});

test("Passport operations reject an anonymous request", async () => {
  const anonymous = await playwrightRequest.newContext({
    baseURL: "http://127.0.0.1:8799",
    extraHTTPHeaders: { "x-yuvin-operator-token": "" },
  });
  try {
    const response = await anonymous.get(
      "/api/v2/consequence-passports/operations",
    );
    expect(response.status()).toBe(401);
    await expect(response.json()).resolves.toMatchObject({
      detail: {
        error: "trusted_principal_required",
        executed: false,
      },
    });
  } finally {
    await anonymous.dispose();
  }
});

test("product console has no document overflow across required viewports", async ({ page }) => {
  const errors = watchErrors(page);

  for (const viewport of VIEWPORTS) {
    await page.setViewportSize({ width: viewport.width, height: viewport.height });
    await page.goto("/console/action-cases");
    await expect(page.getByRole("heading", { name: "Action cases" })).toBeVisible();
    await expect(page.getByRole("link", { name: "Skip to product content" })).toBeAttached();

    const overflow = await page.evaluate(() => {
      const width = Math.max(document.documentElement.scrollWidth, document.body.scrollWidth);
      return width - document.documentElement.clientWidth;
    });
    expect.soft(overflow, `${viewport.name} horizontal document overflow`).toBeLessThanOrEqual(1);

    if (viewport.width <= 820) {
      const menu = page.getByRole("button", { name: "Menu" });
      await expect(menu).toBeVisible();
      await menu.click();
      await expect(page.getByLabel("Product console mobile navigation")).toBeVisible();
      await page.getByRole("button", { name: "Close menu" }).click();
      await expect(page.getByLabel("Product console mobile navigation")).toBeHidden();
    } else {
      await expect(page.getByLabel("Product console navigation")).toBeVisible();
    }
  }

  expect(errors).toEqual([]);
});

test("built-in connector console exposes honest provider scope without credentials", async ({ page }) => {
  const errors = watchErrors(page);

  await page.goto("/console/integrations");
  await expect(page.getByText("0 of 2 actions pass the full matrix")).toBeVisible();
  await expect(page.getByText("0 of 1 actions pass the full matrix")).toBeVisible();

  await page.getByRole("link", { name: "Inspect Stripe" }).click();
  await expect(
    page.getByRole("heading", { level: 1, name: "Stripe Refunds" }),
  ).toBeVisible();
  await expect(page.getByText("Credential exposed to browser")).toBeVisible();
  await expect(page.getByText("Durable before acknowledgement")).toBeVisible();
  await expect(
    page.getByText(
      "the refund action is not qualified across the complete thirteen-dimension matrix for this release",
    ),
  ).toBeVisible();
  await expect(page.getByText("issue_refund", { exact: true })).toBeVisible();

  const body = await page.locator("main").innerText();
  expect(body).not.toContain("Platform resource families");
  expect(body).not.toContain("customer.create");
  expect(body).not.toContain("sk_test_");
  expect(body).not.toContain("github_pat_");
  expect(errors).toEqual([]);
});
