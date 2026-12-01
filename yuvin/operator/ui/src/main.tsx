import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter } from "./app/router";
import { App } from "./app/App";
import "./app/theme.css";

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <BrowserRouter basename="/console">
      <App />
    </BrowserRouter>
  </React.StrictMode>,
);
