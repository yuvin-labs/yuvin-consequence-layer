import type { FormEvent, ReactNode } from "react";
import { useEffect, useRef, useState } from "react";
import { NavLink, useNavigate } from "./router";
import { getConsole } from "../api/client";
import { StatusChip } from "../components/StatusChip";
import { pollInterval, usePoll } from "./usePoll";

type SessionPayload = {
  principal: { principal_id: string; tenant_id: string; roles: string[] };
  settings: { profile_id: string; surface_mode: string; environment?: string };
  console: {
    browser_path: string;
    command_boundary: string;
    product_control_command_boundary: string;
  };
};

const PRODUCT_NAV_GROUPS = [
  {
    label: "Operate",
    items: [
      { to: "/", text: "Home" },
      { to: "/work-queue", text: "Work queue" },
      { to: "/action-cases", text: "Action cases" },
    ],
  },
  {
    label: "Assure",
    items: [
      { to: "/workflow-packs", text: "Workflow packs" },
      { to: "/guardrails", text: "Guardrails" },
      { to: "/integrations", text: "Integrations" },
      { to: "/safety-cases", text: "Safety cases" },
      { to: "/readiness", text: "Readiness" },
    ],
  },
  {
    label: "Prove",
    items: [
      { to: "/operations", text: "Operations" },
      { to: "/audit", text: "Audit" },
      { to: "/release", text: "Release scope" },
      { to: "/developer", text: "Developer" },
    ],
  },
];

const PRODUCT_NAV = PRODUCT_NAV_GROUPS.flatMap((group) =>
  group.items.map((item) => ({ ...item, group: group.label })),
);

export function ProductShell({ children }: { children: ReactNode }) {
  const navigate = useNavigate();
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [searchValue, setSearchValue] = useState("");
  const [commandAnnouncement, setCommandAnnouncement] = useState("No console command has been sent in this session.");
  const menuButtonRef = useRef<HTMLButtonElement | null>(null);
  const drawerWasOpenRef = useRef(false);
  const { data } = usePoll<SessionPayload>(
    () => getConsole<SessionPayload>("/api/v2/session"),
    pollInterval(15000),
  );
  const session = data;
  const environment = session?.settings?.environment || "development";
  const roles = session?.principal?.roles || [];

  useEffect(() => {
    function onCommandStatus(event: Event) {
      const detail = (event as CustomEvent<{ message?: string }>).detail;
      if (detail?.message) setCommandAnnouncement(detail.message);
    }
    window.addEventListener("yuvin-command-status", onCommandStatus);
    return () => window.removeEventListener("yuvin-command-status", onCommandStatus);
  }, []);

  useEffect(() => {
    if (drawerOpen) {
      drawerWasOpenRef.current = true;
      return;
    }
    if (drawerWasOpenRef.current) menuButtonRef.current?.focus();
  }, [drawerOpen]);

  function submitSearch(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const query = searchValue.trim().toLowerCase();
    if (!query) return;
    const match = PRODUCT_NAV.find((item) => item.text.toLowerCase().includes(query));
    if (match) {
      navigate(match.to);
      setSearchValue("");
      setDrawerOpen(false);
    }
  }

  return (
    <div className="product-shell">
      <a className="product-skip-link" href="#product-main">
        Skip to product content
      </a>
      <header className="product-topbar">
        <button
          ref={menuButtonRef}
          className="product-menu-button"
          type="button"
          aria-expanded={drawerOpen}
          aria-controls="product-mobile-nav"
          onClick={() => setDrawerOpen((open) => !open)}
        >
          Menu
        </button>
        <a className="product-brand" href="/console" aria-label="Consequence Layer console home">
          <span className="product-brand-mark" aria-hidden="true">
            CL
          </span>
          <span>
            <strong>Consequence Layer</strong>
          </span>
        </a>
        <form className="product-search" role="search" onSubmit={submitSearch}>
          <label className="sr-only" htmlFor="product-global-search">
            Search product console
          </label>
          <input
            id="product-global-search"
            type="search"
            placeholder="Search cases, evidence, routes"
            value={searchValue}
            onChange={(event) => setSearchValue(event.target.value)}
            list="product-route-options"
          />
          <datalist id="product-route-options">
            {PRODUCT_NAV.map((item) => (
              <option key={item.to} value={item.text} />
            ))}
          </datalist>
          <button type="submit">Open</button>
        </form>
        <div className="product-session">
          <StatusChip
            status={session?.console ? "ready" : "degraded"}
            label={session?.console ? "Command enabled" : "Loading"}
          />
          <span className="product-marker">env {environment}</span>
          <span className="product-marker">tenant {session?.principal?.tenant_id || "pending"}</span>
          <span className="product-marker">role {roles[0] || "pending"}</span>
          <span className="mono">{session?.settings?.profile_id || "profile pending"}</span>
        </div>
      </header>
      {drawerOpen ? (
        <div className="product-mobile-overlay" role="presentation" onClick={() => setDrawerOpen(false)}>
          <aside
            id="product-mobile-nav"
            className="product-mobile-drawer"
            aria-label="Product console mobile navigation"
            onClick={(event) => event.stopPropagation()}
          >
            <div className="product-mobile-drawer-head">
              <strong>Navigation</strong>
              <button type="button" className="btn" onClick={() => setDrawerOpen(false)}>
                Close menu
              </button>
            </div>
            <ProductNav onNavigate={() => setDrawerOpen(false)} />
          </aside>
        </div>
      ) : null}
      <div className="product-layout">
        <aside className="product-sidebar" aria-label="Product console navigation">
          <ProductNav />
        </aside>
        <main id="product-main" className="product-main" tabIndex={-1}>
          <div className="sr-only" role="status" aria-live="polite" aria-atomic="true">
            {commandAnnouncement}
          </div>
          {children}
        </main>
      </div>
    </div>
  );
}

function ProductNav({ onNavigate }: { onNavigate?: () => void }) {
  return (
    <nav className="product-nav">
      {PRODUCT_NAV_GROUPS.map((group) => (
        <section key={group.label} className="product-nav-group" aria-label={`${group.label} navigation`}>
          <div className="product-nav-group-label">{group.label}</div>
          {group.items.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.to === "/"}
              className="product-nav-link"
              onClick={onNavigate}
            >
              {item.text}
            </NavLink>
          ))}
        </section>
      ))}
    </nav>
  );
}
