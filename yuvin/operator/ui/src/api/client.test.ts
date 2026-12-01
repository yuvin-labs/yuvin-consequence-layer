import { afterEach, expect, test, vi } from "vitest";
import { setOperatorToken } from "../app/operator";
import { ConsoleApiError, downloadConsoleJson, getConsole, postJson } from "./client";

afterEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  vi.restoreAllMocks();
});

test("getConsole unwraps the envelope", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          schema_version: "yuvin.console.overview.v1",
          generated_at: "2026-07-02T00:00:00+00:00",
          data: { ok: true },
        }),
        { status: 200 },
      ),
    ),
  );
  const env = await getConsole<{ ok: boolean }>("/api/console/overview");
  expect(env.data.ok).toBe(true);
  expect(env.schema_version).toContain("overview");
});

test("getConsole carries request cancellation and protected headers with GET", async () => {
  const fetch = vi.fn().mockResolvedValue(new Response(JSON.stringify({ data: {} }), { status: 200 }));
  vi.stubGlobal("fetch", fetch);
  setOperatorToken("inspection-secret");
  const controller = new AbortController();
  await getConsole("/api/v2/action-cases/a1/investigation", { signal: controller.signal });
  const [, init] = fetch.mock.calls[0] as [string, RequestInit];
  expect(init.signal).toBe(controller.signal);
  expect(init.method).toBe("GET");
  expect(new Headers(init.headers).get("x-yuvin-operator-token")).toBe("inspection-secret");
});

test("aborted console reads preserve cancellation rather than becoming connectivity errors", async () => {
  const error = new DOMException("Aborted", "AbortError");
  vi.stubGlobal("fetch", vi.fn().mockRejectedValue(error));
  const controller = new AbortController(); controller.abort();
  await expect(getConsole("/api/v2/action-cases/a1/investigation", { signal: controller.signal })).rejects.toBe(error);
});

test("non-2xx becomes a four-part operator error", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn().mockResolvedValue(new Response("boom", { status: 500 })),
  );
  await expect(getConsole("/api/console/overview")).rejects.toMatchObject({
    name: "ConsoleApiError",
    executed: false,
  });
  try {
    await getConsole("/api/console/overview");
  } catch (e) {
    const err = e as ConsoleApiError;
    expect(err.what).toBeTruthy();
    expect(err.whyItMatters).toBeTruthy();
    expect(err.nextStep).toBeTruthy();
  }
});

test("postJson carries idempotency headers and preserves command error details", async () => {
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(new Response(JSON.stringify({ data: { ok: true } }), { status: 202 }))
    .mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          detail: {
            error: "stale_action_state",
            plain_reason: "The action changed before this command arrived.",
            executed: false,
          },
        }),
        { status: 409 },
      ),
    );
  vi.stubGlobal("fetch", fetch);

  await postJson("/api/v1/actions/a1/approve", { expected_state_version: 3 }, {
    headers: { "Idempotency-Key": "cmd-1" },
  });

  const [, init] = fetch.mock.calls[0] as [string, RequestInit];
  expect(new Headers(init.headers).get("Idempotency-Key")).toBe("cmd-1");
  await expect(postJson("/api/v1/actions/a1/approve", {})).rejects.toMatchObject({
    what: "stale_action_state",
    whyItMatters: "The action changed before this command arrived.",
    executed: false,
  });
});

test("requests carry the trusted operator token when configured", async () => {
  const fetch = vi.fn().mockResolvedValue(new Response(JSON.stringify({ data: { ok: true } }), { status: 200 }));
  vi.stubGlobal("fetch", fetch);
  setOperatorToken("operator-secret");

  await postJson("/api/v1/actions/a1/approve", { expected_state_version: 3 });

  const [, init] = fetch.mock.calls[0] as [string, RequestInit];
  expect(new Headers(init.headers).get("x-yuvin-operator-token")).toBe("operator-secret");
});

test("authenticated Passport download uses the same protected console transport", async () => {
  const fetch = vi.fn().mockResolvedValue(
    new Response(JSON.stringify({ envelope_id: "env-1" }), {
      status: 200,
      headers: { "Cache-Control": "private, no-store" },
    }),
  );
  vi.stubGlobal("fetch", fetch);
  setOperatorToken("operator-secret");

  await expect(downloadConsoleJson("/api/v2/consequence-passports/intent-1/download")).resolves.toEqual({
    envelope_id: "env-1",
  });

  const [path, init] = fetch.mock.calls[0] as [string, RequestInit];
  expect(path).toBe("/api/v2/consequence-passports/intent-1/download");
  expect(new Headers(init.headers).get("x-yuvin-operator-token")).toBe("operator-secret");
});

test.each([
  {
    name: "Passport inspection rejects a forbidden viewer",
    status: 403,
    error: "passport_role_required",
    reason: "The trusted principal lacks the tenant-scoped Passport operator role.",
    invoke: () => getConsole("/api/v2/action-cases/refund-1/consequence-passport"),
  },
  {
    name: "Passport issuance reports unavailable capability",
    status: 503,
    error: "passport_service_unavailable",
    reason: "Consequence Passport v2 is unavailable until PostgreSQL issuance parity is implemented; no SQLite sidecar is used.",
    invoke: () => postJson("/api/v2/consequence-passports/issuance", {
      action_id: "refund-1",
      expected_state_version: 8,
      command_id: "passport-transport-1",
    }),
  },
])("$name through the real console transport", async ({ status, error, reason, invoke }) => {
  const fetch = vi.fn().mockResolvedValue(
    new Response(JSON.stringify({ detail: { error, plain_reason: reason, executed: false } }), { status }),
  );
  vi.stubGlobal("fetch", fetch);
  setOperatorToken("operator-secret");

  let captured: ConsoleApiError | undefined;
  try {
    await invoke();
  } catch (caught) {
    captured = caught as ConsoleApiError;
  }

  expect(captured).toMatchObject({
    name: "ConsoleApiError",
    what: error,
    whyItMatters: reason,
    executed: false,
  });
  expect(JSON.stringify(captured)).not.toMatch(/operator-secret|private|credential|access_token|trust_bundle|[A-Za-z]:\\/i);

  const [, init] = fetch.mock.calls[0] as [string, RequestInit];
  expect(new Headers(init.headers).get("x-yuvin-operator-token")).toBe("operator-secret");
});

test.each([
  {
    status: 403,
    error: "passport_role_required",
    reason: "The trusted principal lacks the tenant-scoped Passport operator role.",
  },
  {
    status: 503,
    error: "passport_service_unavailable",
    reason: "Consequence Passport v2 is unavailable until PostgreSQL issuance parity is implemented; no SQLite sidecar is used.",
  },
])("authenticated Passport download safely surfaces $status JSON responses", async ({ status, error, reason }) => {
  const fetch = vi.fn().mockResolvedValue(
    new Response(JSON.stringify({ detail: { error, plain_reason: reason, executed: false } }), { status }),
  );
  vi.stubGlobal("fetch", fetch);
  setOperatorToken("operator-secret");

  let captured: ConsoleApiError | undefined;
  try {
    await downloadConsoleJson("/api/v2/consequence-passports/intent-1/download");
  } catch (caught) {
    captured = caught as ConsoleApiError;
  }

  expect(captured).toBeInstanceOf(ConsoleApiError);
  expect(captured).toMatchObject({ what: error, whyItMatters: reason, executed: false });
  expect(JSON.stringify(captured)).not.toMatch(/operator-secret|private|credential|access_token|trust_bundle|[A-Za-z]:\\/i);
  const [path, init] = fetch.mock.calls[0] as [string, RequestInit];
  expect(path).toBe("/api/v2/consequence-passports/intent-1/download");
  expect(new Headers(init.headers).get("x-yuvin-operator-token")).toBe("operator-secret");
});
