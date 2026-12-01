export type RailStop = {
  key: string;
  label: string;
  state: "done" | "blocked" | "pending";
  detail: string;
};

const COLOR: Record<RailStop["state"], string> = {
  done: "var(--good)",
  blocked: "var(--bad)",
  pending: "var(--text-3)",
};

export function ConsequenceRail({ stops }: { stops: RailStop[] }) {
  return (
    <div style={{ display: "flex", gap: 0, overflowX: "auto", padding: "14px 18px" }}>
      {stops.map((s, i) => (
        <div key={s.key} data-testid="rail-stop" style={{ minWidth: 96, position: "relative" }}>
          {i > 0 ? (
            <div style={{ position: "absolute", left: -48, top: 7, width: 96, height: 2, background: "var(--line)" }} />
          ) : null}
          <div
            style={{
              width: 14,
              height: 14,
              borderRadius: 99,
              border: `3px solid ${COLOR[s.state]}`,
              background: s.state === "done" ? COLOR[s.state] : "var(--card)",
              position: "relative",
              zIndex: 1,
            }}
          />
          <div style={{ fontSize: 11.5, fontWeight: 600, marginTop: 6 }}>{s.label}</div>
          {s.detail ? (
            <div style={{ fontSize: 10.5, color: s.state === "blocked" ? "var(--bad)" : "var(--text-3)", maxWidth: 120 }}>
              {s.detail}
            </div>
          ) : null}
        </div>
      ))}
    </div>
  );
}
