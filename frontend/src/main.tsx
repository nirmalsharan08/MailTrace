import React from "react";
import ReactDOM from "react-dom/client";
import {createHashRouter, RouterProvider} from "react-router-dom";

import {ErrorPage} from "./pages/Error";
import {HealthPage} from "./pages/Health";

const router = createHashRouter([
  {path: "/", element: <HealthPage/>},
  {path: "*", element: <ErrorPage/>},
]);

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <RouterProvider router={router}/>
  </React.StrictMode>,
);