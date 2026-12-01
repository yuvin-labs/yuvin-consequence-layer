import { expect, test } from "@playwright/test";
import { mkdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

// Synthetic browser-only projection. Every API mutation is blocked by the fixture.
const identity = { case_id: "fixture-refund", tenant_id: "fixture-tenant", action_id: "fixture-refund",
  connector_id: "unknown", action_type: "issue_refund", canonical_state: "READBACK_PENDING",
  state_version: 7, as_of: "2026-10-13T12:00:00Z" };
const step = { step_id: "inspect_attempt", label: "Inspect the original attempt", reason_code: "attempt_unresolved" };
const projection = { schema_version: "yuvin.api.v2.investigation.v1", generated_at: identity.as_of,
  data: { read_only: true, writer: "none", case: { ...identity, deadline_at: null,
    observations: ["evidence", "authority", "attempt", "readback"].map((kind) => ({
      observation_id: `fixture-${kind}`, kind, status: "unknown", source: "canonical_internal_projection",
      observed_at: identity.as_of, available_at: identity.as_of, source_ref: null })) },
    decision: { ...identity, strategy: "runbook", recommended_step: step,
      eligible_alternatives: [{ step_id: "refresh_readback", label: "Inspect existing readback", reason_code: "readback_unresolved" },
        { step_id: "escalate", label: "Escalate investigation", reason_code: "unresolved_effect" }],
      reason_codes: ["attempt_unresolved", "readback_unknown", "connector_identity_unavailable"],
      unresolved_questions: ["What happened to the original provider attempt?", "Which connector is bound to this action?"],
      retry_new_effect_blocked: true, model_status: "not_configured", advisory_only: true,
      can_authorize: false, can_execute: false, can_verify: false } } };
const cases = { schema_version: "yuvin.api.v2.action_cases.v1", generated_at: identity.as_of,
  data: { tenant_id: identity.tenant_id, action_cases: [{ case_id: identity.case_id,
    action_id: identity.action_id, headline: "Synthetic refund — original outcome unresolved",
    business_status: "readback_pending", status_label: "Readback pending",
    next_safe_step: "Inspect the original attempt and existing source readback.", quarantine: false,
    canonical: { state: identity.canonical_state, state_version: identity.state_version, state_successful: false },
    blocking_reason_codes: ["readback_unknown"], safe_command_controls: [] }] } };
const output = resolve("../../../.superpowers/sdd/2026-10-13-decision-workbench/task6-browser");

for (const viewport of [{ name: "desktop", width: 1440, height: 1000 }, { name: "mobile", width: 390, height: 844 }]) {
  test(`populated investigation is read-only and keyboard usable on ${viewport.name}`, async ({ page }) => {
    mkdirSync(output, { recursive: true });
    await page.setViewportSize(viewport);
    await page.emulateMedia({ reducedMotion: "reduce" });
    const mutations: string[] = [], browserErrors: string[] = [], external: string[] = [];
    let investigationReads = 0;
    page.on("pageerror", (error) => browserErrors.push(error.message));
    page.on("request", (request) => {
      if (new URL(request.url()).hostname !== "127.0.0.1") external.push(request.url());
    });
    await page.route("**/api/**", async (route) => {
      const request = route.request(), pathname = new URL(request.url()).pathname;
      if (request.method() !== "GET") { mutations.push(request.method() + " " + pathname); await route.abort(); return; }
      if (pathname === "/api/v2/action-cases") { await route.fulfill({ json: cases }); return; }
      if (pathname.endsWith("/fixture-refund/investigation")) {
        investigationReads += 1;
        await route.fulfill({ json: projection }); return;
      }
      await route.continue();
    });
    await page.goto("/console/action-cases");
    const inspect = page.getByRole("button", { name: "Inspect investigation", exact: true });
    await expect(inspect).toBeVisible();
    expect(investigationReads).toBe(0);
    await inspect.focus();
    await page.keyboard.press("Enter");
    const panel = page.locator(".investigation-panel");
    await expect(panel.getByText("New effect retry is blocked")).toBeVisible();
    await expect(panel.getByText("Version 7", { exact: true })).toBeVisible();
    await expect(panel.getByText("Connector identity unavailable", { exact: true })).toBeVisible();
    expect(investigationReads).toBe(1);
    const refresh = panel.getByRole("button", { name: "Refresh investigation" });
    await refresh.focus();
    await page.keyboard.press("Enter");
    await expect.poll(() => investigationReads).toBe(2);
    await expect(panel.getByText("Inspect the original attempt", { exact: true })).toBeVisible();
    await expect(refresh).toBeFocused();
    const layout = await panel.evaluate((element) => {
      const luminance = (rgb: number[]) => rgb.slice(0, 3).map((n) => {
        const c = n / 255; return c <= .04045 ? c / 12.92 : ((c + .055) / 1.055) ** 2.4;
      }).reduce((sum, n, i) => sum + n * [.2126, .7152, .0722][i], 0);
      const parse = (value: string) => (value.match(/[\d.]+/g) || []).map(Number);
      const contrast = [...element.querySelectorAll("h3, .investigation-boundary, .investigation-model, .investigation-retry strong, .investigation-qualification, .investigation-step")].map((node) => {
        const fg = parse(getComputedStyle(node).color);
        let current: Element | null = node; let bg = [255, 255, 255];
        while (current) {
          const candidate = parse(getComputedStyle(current).backgroundColor);
          if (candidate.length === 3 || candidate[3] === 1) { bg = candidate; break; }
          current = current.parentElement;
        }
        const a = luminance(fg), b = luminance(bg);
        return { text: node.textContent, ratio: (Math.max(a, b) + .05) / (Math.min(a, b) + .05) };
      });
      return { overflow: Math.max(document.documentElement.scrollWidth, document.body.scrollWidth) - document.documentElement.clientWidth,
        contrast, refreshOutline: getComputedStyle(element.querySelector("button")!).outlineStyle };
    });
    expect(layout.overflow).toBeLessThanOrEqual(1);
    expect(layout.refreshOutline).not.toBe("none");
    expect(Math.min(...layout.contrast.map((item) => item.ratio))).toBeGreaterThanOrEqual(4.5);
    // Capture the document from its origin so the sticky header does not move
    // into the middle of a stitched full-page screenshot after keyboard scroll.
    await page.evaluate(() => window.scrollTo({ top: 0, behavior: "instant" }));
    await page.screenshot({ path: resolve(output, `${viewport.name}-full.png`), fullPage: true });
    await page.screenshot({ path: resolve(output, `${viewport.name}-viewport.png`) });
    await page.getByRole("button", { name: "Close investigation" }).focus();
    await page.keyboard.press("Enter");
    await expect(inspect).toBeFocused();
    await expect(panel).toHaveCount(0);
    expect(mutations).toEqual([]); expect(browserErrors).toEqual([]); expect(external).toEqual([]);
    writeFileSync(resolve(output, `${viewport.name}.json`), JSON.stringify({ viewport, layout, investigationReads, mutations, browserErrors, external }, null, 2));
  });
}
