export function MetricCard({
  label,
  value,
  tone = "plain",
  note,
}: {
  label: string;
  value: number | string;
  tone?: "good" | "warn" | "plain";
  note?: string;
}) {
  const color = tone === "good" ? "var(--good)" : tone === "warn" ? "var(--warn)" : "var(--text)";
  return (
    <div className="card" style={{ padding: "16px 18px" }}>
      <div style={{ fontSize: 12, color: "var(--text-2)", fontWeight: 500 }}>{label}</div>
      <div style={{ fontSize: 28, fontWeight: 700, letterSpacing: "-0.02em", marginTop: 6, color }}>
        {value}
      </div>
      {note ? <div style={{ fontSize: 11, color: "var(--text-3)", marginTop: 2 }}>{note}</div> : null}
    </div>
  );
}
