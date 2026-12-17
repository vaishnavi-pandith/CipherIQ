import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import { USE_MOCKS } from "./lib/env";
import "./index.css";

async function bootstrap(): Promise<void> {
  // Mock fixtures live in a separate chunk that is only fetched in mock mode.
  if (USE_MOCKS) {
    const { installMocks } = await import("./mocks");
    installMocks();
  }
}

void bootstrap().then(() => {
  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
});
