export type ActionStateMeta = {
  label: string;
  tone: "success" | "warning" | "danger" | "info" | "neutral";
  terminal: boolean;
  successful: boolean;
  known: boolean;
};

const ACTION_STATE_META: Record<string, ActionStateMeta> = {
  PROPOSED: { label: "Proposed", tone: "neutral", terminal: false, successful: false, known: true },
  EVIDENCE_VERIFIED: { label: "Evidence verified", tone: "info", terminal: false, successful: false, known: true },
  PENDING_APPROVAL: { label: "Pending approval", tone: "warning", terminal: false, successful: false, known: true },
  AUTHORIZED: { label: "Authorized, not complete", tone: "info", terminal: false, successful: false, known: true },
  RESERVED: { label: "Reserved", tone: "info", terminal: false, successful: false, known: true },
  EXECUTING: { label: "Executing", tone: "info", terminal: false, successful: false, known: true },
  READBACK_PENDING: { label: "Readback pending", tone: "warning", terminal: false, successful: false, known: true },
  SETTLEMENT_PENDING: { label: "Settlement pending", tone: "warning", terminal: false, successful: false, known: true },
  COMPENSATION_REQUIRED: { label: "Compensation required", tone: "danger", terminal: false, successful: false, known: true },
  VERIFIED: { label: "Completed", tone: "success", terminal: true, successful: true, known: true },
  REJECTED: { label: "Rejected", tone: "danger", terminal: true, successful: false, known: true },
  DENIED: { label: "Denied", tone: "danger", terminal: true, successful: false, known: true },
  DUPLICATE_BLOCKED: { label: "Duplicate blocked", tone: "warning", terminal: true, successful: false, known: true },
  EXPIRED: { label: "Expired", tone: "warning", terminal: true, successful: false, known: true },
  REVOKED: { label: "Revoked", tone: "danger", terminal: true, successful: false, known: true },
  CANCELLED: { label: "Cancelled", tone: "neutral", terminal: true, successful: false, known: true },
  EXECUTION_FAILED: { label: "Execution failed", tone: "danger", terminal: true, successful: false, known: true },
  COMPENSATED: { label: "Compensated", tone: "warning", terminal: true, successful: false, known: true },
  COMPENSATION_FAILED: { label: "Compensation failed", tone: "danger", terminal: true, successful: false, known: true },
};

export function normalizeActionState(state: unknown): string {
  return String(state ?? "").trim().replace(/[-\s]+/g, "_").toUpperCase();
}

export function actionStateMeta(state: unknown): ActionStateMeta {
  const normalized = normalizeActionState(state);
  return (
    ACTION_STATE_META[normalized] ?? {
      label: "Needs review",
      tone: "warning",
      terminal: false,
      successful: false,
      known: false,
    }
  );
}

export function isActionStateSuccessful(state: unknown): boolean {
  return normalizeActionState(state) === "VERIFIED";
}
