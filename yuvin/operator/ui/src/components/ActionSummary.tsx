import { ActionStateBadge } from "./ActionStateBadge";

export type CanonicalActionRow = {
  action_id: string;
  action_type?: string;
  state: string;
  state_label?: string;
  state_version?: number;
  state_source?: string;
  descriptor_status?: string;
  action_relationship?: string;
  parent_action_id?: string;
};

export type ActionSummary = {
  action_count: number;
  verified_count: number;
  pending_count: number;
  intervention_required: boolean;
  all_required_verified: boolean;
  actions: CanonicalActionRow[];
};

export function ActionSummaryLine({ summary }: { summary: ActionSummary }) {
  const denominator = summary.action_count || summary.actions.length;
  const label = summary.all_required_verified
    ? `Verified ${summary.verified_count}/${denominator}`
    : summary.intervention_required
      ? `Intervention ${summary.verified_count}/${denominator}`
      : `Pending ${summary.pending_count}/${denominator}`;
  return (
    <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
      <span className="mono muted" style={{ fontSize: 10.5 }}>
        {label}
      </span>
      {summary.actions.slice(0, 4).map((action) => (
        <ActionStateBadge key={action.action_id} state={action.state} label={action.state_label} />
      ))}
    </div>
  );
}

export function ActionSummaryPanel({ summary }: { summary: ActionSummary }) {
  return (
    <div>
      <div style={{ padding: "10px 18px", display: "flex", justifyContent: "space-between", gap: 12 }}>
        <ActionSummaryLine summary={summary} />
        <span className="mono muted" style={{ fontSize: 10.5 }}>
          all required verified: {summary.all_required_verified ? "yes" : "no"}
        </span>
      </div>
      {summary.actions.map((action) => (
        <div
          key={action.action_id}
          style={{ padding: "10px 18px", borderTop: "1px solid var(--line)", display: "flex", gap: 10 }}
        >
          <div style={{ flex: 1, minWidth: 0 }}>
            <div className="mono" style={{ fontSize: 11.5, color: "var(--brand)" }}>
              {action.action_id}
            </div>
            <div style={{ fontSize: 12.5 }}>{action.action_type || "Canonical action"}</div>
            <div className="mono muted" style={{ fontSize: 10.5 }}>
              v{action.state_version || 0} | {action.action_relationship || "required"} | descriptor{" "}
              {action.descriptor_status || "unknown"}
            </div>
          </div>
          <ActionStateBadge state={action.state} label={action.state_label} />
        </div>
      ))}
    </div>
  );
}
