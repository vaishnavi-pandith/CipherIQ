import { create } from "zustand";

export type DemoRole =
  | "analyst"
  | "approver"
  | "operator"
  | "auditor"
  | "admin"
  | "viewer";

export type DemoTenant = "tenant-a" | "tenant-b";

interface AuthState {
  tenant: DemoTenant;
  role: DemoRole;
  useMocks: boolean;
  setTenant: (tenant: DemoTenant) => void;
  setRole: (role: DemoRole) => void;
}

export const useAuthStore = create<AuthState>((set) => ({
  tenant: "tenant-a",
  role: "analyst",
  useMocks: (import.meta.env.VITE_USE_MOCKS ?? "true") !== "false",
  setTenant: (tenant) => set({ tenant }),
  setRole: (role) => set({ role }),
}));
