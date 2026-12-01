import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import App from "../App";

// A fake backend: one shared session flag, the same rules as backend/api/auth.py.
let signedIn = false;
const calls: string[] = [];
const json = (status: number, body: unknown) => ({ ok: status >= 200 && status < 300, status, json: async () => body }) as Response;

beforeEach(() => {
  signedIn = false;
  calls.length = 0;
  vi.stubGlobal("location", { origin: "http://localhost" } as Location);
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      calls.push(`${init?.method ?? "GET"} ${url}`);
      if (url.includes("/auth/login")) {
        const { username, password } = JSON.parse(String(init?.body));
        if (username === "user@example.com" && password === "secret") {
          signedIn = true;
          return json(200, { authenticated: true, username });
        }
        return json(401, { detail: "Incorrect username or password." });
      }
      if (url.includes("/auth/logout")) {
        signedIn = false;
        return { ok: true, status: 204, json: async () => null } as Response;
      }
      if (!signedIn) return json(401, { detail: "Sign in to continue." });
      if (url.includes("/auth/session")) return json(200, { authenticated: true, username: "user@example.com" });
      if (url.includes("/health")) return json(200, { status: "ok", alert_creation: false });
      return json(200, { alerts: [], total: 0, limit: 25, offset: 0, clusters: [], routings: [] });
    }),
  );
});
afterEach(() => vi.unstubAllGlobals());

const renderApp = () =>
  render(
    <MemoryRouter initialEntries={["/alerts"]}>
      <App />
    </MemoryRouter>,
  );

async function signIn(password = "secret") {
  await userEvent.type(await screen.findByLabelText("Username"), "user@example.com");
  await userEvent.type(screen.getByLabelText("Password"), password);
  await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
}

describe("sign-in", () => {
  it("shows only the sign-in screen until the user signs in", async () => {
    renderApp();
    expect(await screen.findByRole("form", { name: "Sign in" })).toBeTruthy();
    expect(screen.queryByRole("navigation")).toBeNull();
    expect(screen.queryByRole("heading", { name: "Alerts" })).toBeNull();
    expect(calls.filter((c) => !c.includes("/auth/"))).toEqual([]); // no data requested
  });

  it("rejects wrong credentials with a message", async () => {
    renderApp();
    await signIn("wrong");
    expect((await screen.findByRole("alert")).textContent).toContain("Incorrect username or password.");
    expect(screen.queryByRole("heading", { name: "Alerts" })).toBeNull();
  });

  it("opens the application after a correct sign-in, and signs out", async () => {
    renderApp();
    await signIn();
    expect(await screen.findByRole("heading", { name: "Alerts" })).toBeTruthy();
    expect(screen.getByText("user@example.com")).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Sign out" }));
    expect(await screen.findByRole("form", { name: "Sign in" })).toBeTruthy();
    expect(calls).toContain("POST /api/auth/logout");
  });

  it("returns to sign-in when the session expires mid-use", async () => {
    renderApp();
    await signIn();
    await screen.findByRole("heading", { name: "Alerts" });
    signedIn = false; // server-side session ends
    await userEvent.click(screen.getByRole("link", { name: "Clusters" }));
    await waitFor(() => expect(screen.getByRole("form", { name: "Sign in" })).toBeTruthy());
  });
});
