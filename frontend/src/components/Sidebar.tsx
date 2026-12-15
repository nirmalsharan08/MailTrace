import { NavLink } from "react-router-dom";

interface NavItem {
  name: string;
  path: string;
  badge: string;
}

const NAV_ITEMS: NavItem[] = [
  { name: "Dashboard", path: "/dashboard", badge: "OV" },
  { name: "Analyze", path: "/analyze", badge: "AN" },
  { name: "Campaigns", path: "/campaigns", badge: "CM" },
  { name: "Graph Explorer", path: "/graph", badge: "GR" },
  { name: "Audit Log", path: "/audit", badge: "AU" },
];

export function Sidebar() {
  return (
    <aside className="sidebar">
      <div className="sidebar-brand">
        <span className="brand-mark">MT</span>
        <div>
          <div className="brand-title">MailTrace</div>
          <div className="brand-subtitle">Email Forensics</div>
        </div>
      </div>
      <nav className="nav">
        {NAV_ITEMS.map((item) => (
          <NavLink
            key={item.path}
            to={item.path}
            className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}
          >
            <span className="nav-badge">{item.badge}</span>
            <span className="nav-label">{item.name}</span>
          </NavLink>
        ))}
      </nav>
    </aside>
  );
}
