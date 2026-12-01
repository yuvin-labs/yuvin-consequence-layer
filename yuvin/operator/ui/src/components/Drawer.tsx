import type { ReactNode } from "react";

function jsonFilename(title: string): string {
  const slug = title
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return `${slug || "console-data"}.json`;
}

export function Drawer({
  open,
  onClose,
  title,
  inspect,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  inspect?: unknown;
  children: ReactNode;
}) {
  if (!open) return null;

  function downloadJson() {
    if (inspect === undefined) return;
    const blob = new Blob([JSON.stringify(inspect, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = jsonFilename(title);
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  return (
    <div
      style={{ position: "fixed", inset: 0, background: "rgba(11,15,23,.35)", zIndex: 40 }}
      onClick={onClose}
    >
      <aside
        onClick={(e) => e.stopPropagation()}
        style={{
          position: "absolute",
          right: 0,
          top: 0,
          bottom: 0,
          width: 480,
          maxWidth: "90vw",
          background: "var(--card)",
          borderLeft: "1px solid var(--line)",
          padding: 20,
          overflowY: "auto",
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <h3 style={{ fontSize: 15 }}>{title}</h3>
          <button className="btn" onClick={onClose}>
            Close
          </button>
        </div>
        <div style={{ marginTop: 14 }}>{children}</div>
        {inspect !== undefined ? (
          <div style={{ display: "flex", alignItems: "flex-start", gap: 8, marginTop: 16 }}>
            <details style={{ flex: 1 }}>
              <summary style={{ cursor: "pointer", fontSize: 12, color: "var(--text-2)" }}>
                Inspect raw data
              </summary>
              <pre
                className="mono"
                style={{
                  fontSize: 11,
                  background: "var(--bg)",
                  padding: 12,
                  borderRadius: 8,
                  overflowX: "auto",
                  marginTop: 8,
                }}
              >
                {JSON.stringify(inspect, null, 2)}
              </pre>
            </details>
            <button className="btn" onClick={downloadJson}>
              Download JSON
            </button>
          </div>
        ) : null}
      </aside>
    </div>
  );
}
