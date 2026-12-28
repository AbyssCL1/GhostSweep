import React from "react";
import ReactDOM from "react-dom/client";
import "@fontsource-variable/inter";
import { MotionConfig } from "motion/react";
import * as Tooltip from "@radix-ui/react-tooltip";
import { ErrorBoundary } from "./components/ErrorBoundary";
import App from "./App";
import "./styles/tokens.css";

const rootEl = document.getElementById("root");
if (rootEl) {
  ReactDOM.createRoot(rootEl).render(
    <React.StrictMode>
      <ErrorBoundary>
        <MotionConfig reducedMotion="user">
          <Tooltip.Provider delayDuration={450} skipDelayDuration={200}>
            <App />
          </Tooltip.Provider>
        </MotionConfig>
      </ErrorBoundary>
    </React.StrictMode>,
  );
}
