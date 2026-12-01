import type { ConsoleApiError } from "../api/client";

export function ErrorState({ error }: { error: ConsoleApiError }) {
  return (
    <div
      className="card"
      style={{ padding: 16, borderColor: "var(--warn)", background: "var(--warn-bg)" }}
      role="alert"
    >
      <div style={{ fontWeight: 600 }}>{error.what}</div>
      <div style={{ fontSize: 12.5, marginTop: 4 }}>{error.whyItMatters}</div>
      <div style={{ fontSize: 12.5, marginTop: 4, fontWeight: 500 }}>{error.nextStep}</div>
      <div style={{ fontSize: 12, marginTop: 6, color: "var(--text-2)" }}>
        {error.executed ? "An action may have executed — check Receipts." : "No action was executed."}
      </div>
    </div>
  );
}
