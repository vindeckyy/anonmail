import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach, vi } from "vitest";
import { resetSensitiveClipboardStateForTests } from "../lib/format";
import { resetBridgeTokenForTests, setRpcTransportForTests } from "../types/rpc";

afterEach(() => {
  cleanup();
  setRpcTransportForTests(null);
  resetBridgeTokenForTests();
  resetSensitiveClipboardStateForTests();
  localStorage.clear();
  document.documentElement.setAttribute("data-theme", "dark");
  vi.restoreAllMocks();
});
