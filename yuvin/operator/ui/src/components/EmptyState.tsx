export function EmptyState({
  title,
  body,
  actionLabel,
  onAction,
}: {
  title: string;
  body: string;
  actionLabel?: string;
  onAction?: () => void;
}) {
  return (
    <div style={{ padding: "40px 24px", textAlign: "center" }}>
      <div style={{ fontWeight: 600, fontSize: 14 }}>{title}</div>
      <div style={{ color: "var(--text-2)", fontSize: 12.5, marginTop: 6 }}>{body}</div>
      {actionLabel && onAction ? (
        <button className="btn btn-primary" style={{ marginTop: 14 }} onClick={onAction}>
          {actionLabel}
        </button>
      ) : null}
    </div>
  );
}
