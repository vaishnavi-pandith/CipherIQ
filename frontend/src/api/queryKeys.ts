import { useAuthStore } from "@/stores/authStore";

/**
 * Query keys are always prefixed with tenant and role, so a cached response can never be
 * served across a tenant or RBAC boundary even if a cache clear were missed.
 */
export function useScopedKey(...parts: readonly unknown[]): readonly unknown[] {
  const tenant = useAuthStore((s) => s.tenant);
  const role = useAuthStore((s) => s.role);
  return [tenant, role, ...parts];
}
