import type React from "react";
import { actionStateMeta, normalizeActionState } from "./actionState";

const TONES: Record<string, React.CSSProperties> = {
  success: { background: "var(--good-bg)", color: "var(--good)" },
  warning: { background: "var(--warn-bg)", color: "var(--warn)" },
  danger: { background: "var(--bad-bg)", color: "var(--bad)" },
  info: { background: "var(--info-bg)", color: "var(--info)" },
  neutral: { background: "#EEF0F2", color: "var(--text-2)" },
};

export function ActionStateBadge({ state, label }: { state: unknown; label?: string }) {
  const meta = actionStateMeta(state);
  const normalized = normalizeActionState(state);
  const text = meta.known ? label || meta.label : meta.label;
  return (
    <span
      aria-label={`Action state: ${text}${meta.successful ? ", verified success" : ", not successful"}`}
      data-action-state={normalized || "UNKNOWN"}
      data-successful={meta.successful ? "true" : "false"}
      data-tone={meta.tone}
      title={meta.known ? text : `Unknown action state: ${String(state ?? "") || "empty"}`}
      style={{
        ...TONES[meta.tone],
        fontSize: 11,
        fontWeight: 700,
        borderRadius: 99,
        padding: "2px 9px",
        whiteSpace: "nowrap",
      }}
    >
      {text}
    </span>
  );
}
