import { request } from "./client";

export interface Session {
  authenticated: boolean;
  username: string | null;
}

export const getSession = () => request<Session>("/auth/session");

export const login = (username: string, password: string) =>
  request<Session>("/auth/login", { method: "POST", body: JSON.stringify({ username, password }) });

export const logout = () => request<void>("/auth/logout", { method: "POST" });
