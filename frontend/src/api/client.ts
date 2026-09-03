import axios, { AxiosError, InternalAxiosRequestConfig } from "axios";

import { useAuthStore } from "../store/auth";
import type { ProblemDetails } from "../types/cyberhunter";

export const api = axios.create({
  baseURL: "/api/v1",
  timeout: 15000
});

const tokenApi = axios.create({ baseURL: "/api/v1", timeout: 15000 });
let refreshPromise: Promise<string> | null = null;

type RetryableRequest = InternalAxiosRequestConfig & { _retry?: boolean };

async function refreshAccessToken(): Promise<string> {
  const state = useAuthStore.getState();
  if (!state.refreshToken) {
    throw new Error("No refresh session is available.");
  }
  const response = await tokenApi.post<{
    access_token: string;
    refresh_token: string;
    session_id: string;
  }>("/auth/refresh", { refresh_token: state.refreshToken });
  state.updateTokens(
    response.data.access_token,
    response.data.refresh_token,
    response.data.session_id
  );
  return response.data.access_token;
}

api.interceptors.request.use((config) => {
  const token = useAuthStore.getState().token;
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  config.headers["X-Request-ID"] = crypto.randomUUID();
  return config;
});

api.interceptors.response.use(
  (response) => response,
  async (error: AxiosError<ProblemDetails>) => {
    const request = error.config as RetryableRequest | undefined;
    const excluded = ["/auth/login", "/auth/register", "/auth/refresh", "/auth/logout"];
    if (
      error.response?.status === 401 &&
      request &&
      !request._retry &&
      !excluded.some((path) => request.url?.endsWith(path)) &&
      useAuthStore.getState().refreshToken
    ) {
      request._retry = true;
      try {
        refreshPromise ??= refreshAccessToken().finally(() => {
          refreshPromise = null;
        });
        const token = await refreshPromise;
        request.headers.Authorization = `Bearer ${token}`;
        return api.request(request);
      } catch {
        useAuthStore.getState().clearSession();
      }
    } else if (error.response?.status === 401) {
      useAuthStore.getState().clearSession();
    }
    return Promise.reject(error);
  }
);

export function errorMessage(error: unknown): string {
  if (axios.isAxiosError<ProblemDetails>(error)) {
    return error.response?.data?.detail ?? error.message;
  }
  if (error instanceof Error) {
    return error.message;
  }
  return "The request failed.";
}
