import React from "react";
import ReactDOM from "react-dom/client";
import { createHashRouter, RouterProvider } from "react-router-dom";

import { AppShell } from "./components/AppShell";
import { Sidebar } from "./components/Sidebar";
import { Footer } from "./components/Footer";
import { DashboardPage } from "./pages/Dashboard";
import { AnalyzePage } from "./pages/Analyze";
import { EmailDetailPage } from "./pages/EmailDetail";
import { CampaignsPage } from "./pages/Campaigns";
import { GraphPage } from "./pages/Graph";
import { AuditPage } from "./pages/Audit";
import { ErrorPage } from "./pages/Error";
import "./styles/global.css";

const router = createHashRouter([
  { path: "/", element: <DashboardPage /> },
  {
    element: <AppShell />,
    children: [
      { path: "dashboard", element: <DashboardPage /> },
      { path: "analyze", element: <AnalyzePage /> },
      { path: "email/:id", element: <EmailDetailPage /> },
      { path: "campaigns", element: <CampaignsPage /> },
      { path: "graph", element: <GraphPage /> },
      { path: "audit", element: <AuditPage /> },
    ],
  },
  { path: "*", element: <ErrorPage /> },
]);

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <RouterProvider router={router} />
  </React.StrictMode>,
);