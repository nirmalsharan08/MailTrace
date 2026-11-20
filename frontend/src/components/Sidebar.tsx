import { NavLink } from "react-router-dom";

interface NavItem {
  name: string;
  path: string;
  icon: string;
}

const NAV_ITEMS: NavItem[] = [
  { name: "Dashboard", path: "/dashboard", icon: "📊" },
  { name: "Analyze", path: "/analyze", icon: "📧" },
  { name: "Campaigns", path: "/campaigns", icon: "📁" },
  { name: "Graph", path: "/graph", icon: "🔗" },
  { name: "Audit", path: "/audit", icon: "🔐" },
];

export function Sidebar() {
  return (
    <aside className="sidebar">
      <nav className="nav">
        {NAV_ITEMS.map((item) => (
          <NavLink
            key={item.path}
            to={item.path}
            end
            className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}
          >
            <span className="nav-icon">{item.icon}</span>
            <span className="nav-label">{item.name}</span>
          </NavLink>
        ))}
      </nav>
    </aside>
  );
}