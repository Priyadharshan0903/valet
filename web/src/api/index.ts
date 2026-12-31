import { createHttpApi } from "./http";
import { createMockApi } from "./mock";
import type { AdminApi } from "./types";

export * from "./types";
export { ApiError } from "./http";

const useMock = import.meta.env.VITE_USE_MOCK !== "false";
const apiUrl = (import.meta.env.VITE_API_URL ?? "").replace(/\/$/, "");

export const IS_MOCK = useMock;
/** Approvals come to the Go API in phase 9. The mock already has them. */
export const HAS_APPROVALS = useMock;
export const api: AdminApi = useMock ? createMockApi() : createHttpApi(apiUrl);
