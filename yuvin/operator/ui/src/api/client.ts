import { getOperatorToken } from "../app/operator";

export type Envelope<T> = {
  schema_version: string;
  generated_at: string;
  data: T;
};

export class ConsoleApiError extends Error {
  name = "ConsoleApiError";
  constructor(
    public what: string,
    public whyItMatters: string,
    public nextStep: string,
    public executed: boolean = false,
  ) {
    super(what);
  }
}

async function request(path: string, init?: RequestInit): Promise<Response> {
  const headers = new Headers(init?.headers);
  const operatorToken = getOperatorToken();
  if (operatorToken && !headers.has("x-yuvin-operator-token")) {
    headers.set("x-yuvin-operator-token", operatorToken);
  }
  let resp: Response;
  try {
    resp = await fetch(path, { ...init, headers });
  } catch (error) {
    if (init?.signal?.aborted || (error instanceof Error && error.name === "AbortError")) throw error;
    throw new ConsoleApiError(
      "The console can't reach the Consequence Layer server.",
      "Live data is unavailable; nothing executes unnoticed while disconnected.",
      "Check that the Consequence Layer server is running on port 8765, then refresh.",
    );
  }
  if (!resp.ok) {
    let detail: Record<string, unknown> = {};
    try {
      const parsed = (await resp.clone().json()) as { detail?: Record<string, unknown> } | Record<string, unknown>;
      const candidate = "detail" in parsed ? parsed.detail : parsed;
      if (candidate && typeof candidate === "object") detail = candidate as Record<string, unknown>;
    } catch {
      detail = {};
    }
    throw new ConsoleApiError(
      String(detail.error || `The server answered ${resp.status} for ${path}.`),
      String(detail.plain_reason || "This panel's data may be stale or incomplete."),
      "Refresh the panel before sending another action command.",
      Boolean(detail.executed),
    );
  }
  return resp;
}

export async function getConsole<T>(path: string, init?: RequestInit): Promise<Envelope<T>> {
  const resp = await request(path, { ...init, method: "GET" });
  return (await resp.json()) as Envelope<T>;
}

export async function postJson<T>(path: string, body: unknown, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  if (!headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  const resp = await request(path, {
    ...init,
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
  return (await resp.json()) as T;
}

/** Download immutable JSON through the authenticated console transport. */
export async function downloadConsoleJson(path: string): Promise<unknown> {
  const resp = await request(path);
  return (await resp.json()) as unknown;
}
