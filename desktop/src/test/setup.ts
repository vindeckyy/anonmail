import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach, vi } from "vitest";
import { setRpcTransportForTests } from "../types/rpc";

afterEach(() => {
  cleanup();
  setRpcTransportForTests(null);
  localStorage.clear();
  document.documentElement.setAttribute("data-theme", "dark");
  vi.restoreAllMocks();
});
