import "@fontsource-variable/inter";
import { isTauri } from "@tauri-apps/api/core";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { Crash } from "./components/Crash";
import { BackendContext, tauriBackend } from "./lib/backend";
import "./styles/tokens.css";
import "./styles/app.css";

const backend =
  import.meta.env.DEV && !isTauri() ? (await import("./lib/sample")).createSampleBackend() : tauriBackend;

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Crash>
      <BackendContext value={backend}>
        <App />
      </BackendContext>
    </Crash>
  </StrictMode>,
);
