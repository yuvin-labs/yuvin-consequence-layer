export type ReceiptView = {
  receipt_type: string;
  at: string;
  plain_reason: string;
  reason_code?: string;
};

export function ReceiptTimeline({ receipts }: { receipts: ReceiptView[] }) {
  return (
    <div style={{ padding: "6px 18px 14px" }}>
      {receipts.map((r, i) => (
        <div key={i} style={{ display: "flex", gap: 12, padding: "8px 0", borderBottom: "1px solid var(--line)" }}>
          <span className="mono muted" style={{ fontSize: 10.5, width: 60, flexShrink: 0 }}>
            {r.at ? r.at.slice(11, 19) : ""}
          </span>
          <div>
            <div className="mono" style={{ fontSize: 11.5, fontWeight: 500 }}>{r.receipt_type}</div>
            <div style={{ fontSize: 11.5, color: "var(--text-2)" }}>{r.plain_reason}</div>
          </div>
        </div>
      ))}
    </div>
  );
}
