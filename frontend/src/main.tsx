import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { Toasty, TooltipProvider } from "@cloudflare/kumo";
import "./index.css";
import App from "./App";
import { toastManager } from "./toast";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Toasty toastManager={toastManager}>
      <TooltipProvider>
        <div className="isolate min-h-screen bg-kumo-canvas text-kumo-default">
          <App />
        </div>
      </TooltipProvider>
    </Toasty>
  </StrictMode>,
);
