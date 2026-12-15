import React from "react";
import ReactDOM from "react-dom/client";
import { createHashRouter, RouterProvider } from "react-router-dom";

import { AppShell } from "./components/AppShell";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { AnalyzePage } from "./pages/Analyze";
import { AuditPage } from "./pages/Audit";
import { CampaignsPage } from "./pages/Campaigns";
import { DashboardPage } from "./pages/Dashboard";
import { EmailDetailPage } from "./pages/EmailDetail";
import { ErrorPage } from "./pages/Error";
import { GraphPage } from "./pages/Graph";
import "leaflet/dist/leaflet.css";
import "./styles/global.css";

const router = createHashRouter([
  {
    element: <AppShell />,
    children: [
      { index: true, path: "", element: <DashboardPage /> },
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
    <ErrorBoundary>
      <RouterProvider router={router} />
    </ErrorBoundary>
  </React.StrictMode>,
);
