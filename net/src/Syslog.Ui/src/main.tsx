import React from "react";
import ReactDOM from "react-dom/client";
import "./index.css";
import { App } from "./App";
import { applyTheme } from "./state/prefs";
import { badge } from "./state/AlertWatch";

applyTheme();
badge(0, false);     // the tab icon; the alert watcher adds the open-alert count after sign-in

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
