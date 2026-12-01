const LABELS: Record<string, [string, string]> = {
  // status -> [label, tone]
  readback_verified: ["Verified by readback", "good"],
  verified: ["Verified", "good"],
  completed: ["Completed", "good"],
  authorized: ["Authorized", "good"],
  pass: ["Passed", "good"],
  pending_approval: ["Pending approval", "warn"],
  pending_settlement: ["Settlement pending", "info"],
  settling: ["Settlement pending", "info"],
  running: ["Running", "info"],
  recorded: ["Recorded", "plain"],
  denied: ["Denied", "bad"],
  blocked: ["Blocked", "bad"],
  failed: ["Failed", "bad"],
  fail: ["Failed", "bad"],
  attention: ["Needs attention", "warn"],
  ready: ["Ready", "good"],
  operating: ["Operating safely", "good"],
  degraded: ["Degraded", "warn"],
};

export function StatusChip({ status, label }: { status: string; label?: string }) {
  const [text, tone] = LABELS[status] ?? [label ?? status, "plain"];
  return (
    <span
      className={`status-chip status-chip-${tone}`}
      aria-label={`Status: ${label ?? text}`}
    >
      {label ?? text}
    </span>
  );
}
