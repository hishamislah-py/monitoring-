"""
Shared demo login (backend/api/auth.py).

Every endpoint except /auth/* must refuse a request without a valid session
cookie; the right credentials give a signed HttpOnly cookie that opens the API;
wrong, tampered or expired sessions are refused; logout ends the session; with
no credentials configured nobody can sign in; and the credentials never appear
in the source code. Runs against temporary copies of the data files.

Run directly: python backend/tests/api/test_auth.py
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from backend.paths import DATASET_PATH, PROJECT_ROOT  # noqa: E402

TMP = Path(tempfile.mkdtemp(prefix="uc3_auth_"))
shutil.copy(DATASET_PATH, TMP / "dataset.json")
os.environ.pop("DEMO_AUTH_DISABLED", None)
os.environ["UC3_DATASET_PATH"] = str(TMP / "dataset.json")
os.environ["UC3_ROUTING_PATH"] = str(TMP / "routing.json")
os.environ["UC3_AI_CACHE_PATH"] = str(TMP / "ai_cache.json")
# Test credentials, set explicitly so the suite never depends on the real .env values.
USER, PASSWORD = "tester@example.com", "test-pass-123"
os.environ["DEMO_USERNAME"] = USER
os.environ["DEMO_PASSWORD"] = PASSWORD

from fastapi.testclient import TestClient  # noqa: E402

from backend.api import app  # noqa: E402
from backend.api.auth import COOKIE_NAME, SESSION_SECONDS, AuthConfig, make_token, read_token  # noqa: E402

passed: list[str] = []
failed: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    (passed if cond else failed).append(f"{name}{(' — ' + detail) if detail else ''}")
    print(f"  {'PASS' if cond else 'FAIL'}  {name}{(' — ' + detail) if detail and not cond else ''}")


PROTECTED_GETS = ["/health", "/alerts", "/alerts/ALRT-0001", "/alerts/form-options", "/clusters", "/routing",
                  "/docs", "/openapi.json"]


def main() -> int:
    with TestClient(app) as c:
        print("[1] signed out: everything but /auth/* is refused")
        for path in PROTECTED_GETS:
            r = c.get(path)
            check(f"GET {path} -> 401", r.status_code == 401, str(r.status_code))
        r = c.post("/investigate", json={"alert": {"alert_id": "x"}})
        check("POST /investigate -> 401 before validation", r.status_code == 401, str(r.status_code))
        r = c.put("/alerts/ALRT-0001/routing", json={})
        check("PUT routing -> 401 before validation", r.status_code == 401, str(r.status_code))
        check("GET /auth/session -> 401", c.get("/auth/session").status_code == 401)

        print("[2] wrong credentials are refused")
        for name, body in [("wrong password", {"username": USER, "password": "nope"}),
                           ("wrong username", {"username": "someone@else.com", "password": PASSWORD}),
                           ("empty", {"username": "", "password": ""})]:
            r = c.post("/auth/login", json=body)
            check(f"{name} -> 401", r.status_code == 401, str(r.status_code))
            check(f"{name}: no session cookie set", COOKIE_NAME not in r.cookies)
        check("still refused after failed logins", c.get("/alerts").status_code == 401)

        print("[3] correct credentials open the API")
        r = c.post("/auth/login", json={"username": USER.upper(), "password": PASSWORD})
        check("login -> 200 (username is case-insensitive)", r.status_code == 200, r.text)
        check("response names the user", r.json().get("username") == USER, r.text)
        set_cookie = r.headers.get("set-cookie", "")
        check("cookie is HttpOnly", "httponly" in set_cookie.lower(), set_cookie)
        check("cookie is SameSite=Lax", "samesite=lax" in set_cookie.lower(), set_cookie)
        check("password is not in the cookie", PASSWORD not in set_cookie)
        for path in ["/health", "/alerts", "/clusters", "/routing"]:
            r = c.get(path)
            check(f"GET {path} -> 200 when signed in", r.status_code == 200, str(r.status_code))
        r = c.get("/auth/session")
        check("session reports the user", r.status_code == 200 and r.json()["username"] == USER, r.text)

        print("[4] forged, tampered and expired sessions are refused")
        good = c.cookies.get(COOKIE_NAME)
        c.cookies.set(COOKIE_NAME, good[:-2] + ("AA" if not good.endswith("AA") else "BB"))
        check("tampered signature -> 401", c.get("/alerts").status_code == 401)
        cfg = AuthConfig(enabled=True, username=USER, password=PASSWORD, secret=b"another-secret")
        c.cookies.set(COOKIE_NAME, make_token(cfg, USER))
        check("token signed with another key -> 401", c.get("/alerts").status_code == 401)
        live = app.state.auth
        expired = make_token(live, USER, now=time.time() - SESSION_SECONDS - 60)
        check("expired token is not accepted", read_token(live, expired) is None)
        c.cookies.set(COOKIE_NAME, expired)
        check("expired session -> 401", c.get("/alerts").status_code == 401)
        c.cookies.set(COOKIE_NAME, good)
        check("original session still valid", c.get("/alerts").status_code == 200)

        print("[5] logout ends the session")
        c.cookies.clear()  # drop the hand-set cookies above; sign in the normal way
        check("fresh login -> 200", c.post("/auth/login", json={"username": USER, "password": PASSWORD}).status_code == 200)
        check("signed in before logout", c.get("/alerts").status_code == 200)
        r = c.post("/auth/logout")
        check("logout -> 204", r.status_code == 204, str(r.status_code))
        check("data refused after logout", c.get("/alerts").status_code == 401)
        check("session refused after logout", c.get("/auth/session").status_code == 401)

    print("[6] no credentials configured: nobody can sign in")
    with TestClient(app) as c:
        # Startup would reload the real .env, so swap in an empty configuration directly.
        app.state.auth = AuthConfig.from_env({})
        check("empty config is enabled but not configured", app.state.auth.enabled and not app.state.auth.configured)
        r = c.post("/auth/login", json={"username": USER, "password": PASSWORD})
        check("login -> 503 when not configured", r.status_code == 503, str(r.status_code))
        check("no cookie set", COOKIE_NAME not in r.cookies)
        check("data still refused", c.get("/alerts").status_code == 401)

    print("[6b] only DEMO_USERNAME / DEMO_PASSWORD are read")
    for prefix in ("UC3_AUTH", "DEMO_AUTH"):  # earlier names, now obsolete
        old = AuthConfig.from_env({f"{prefix}_USERNAME": USER, f"{prefix}_PASSWORD": PASSWORD})
        check(f"obsolete {prefix}_USERNAME/_PASSWORD are ignored", old.enabled and not old.configured)
    new = AuthConfig.from_env({"DEMO_USERNAME": USER, "DEMO_PASSWORD": PASSWORD})
    check("DEMO_USERNAME / DEMO_PASSWORD configure sign-in", new.configured and new.username == USER)
    check("DEMO_AUTH_DISABLED turns the check off", not AuthConfig.from_env({"DEMO_AUTH_DISABLED": "1"}).enabled)
    check("session cookie name is generic", COOKIE_NAME == "demo_session", COOKIE_NAME)

    print("[7] credentials live only in the environment")
    # The real values are read from .env here, never written into this file.
    from dotenv import dotenv_values
    real = [v for k, v in dotenv_values(PROJECT_ROOT / ".env").items()
            if k in ("DEMO_USERNAME", "DEMO_PASSWORD") and v]
    sources = [p for p in PROJECT_ROOT.rglob("*") if p.is_file() and p.suffix in (".py", ".ts", ".tsx", ".md", ".example", ".yaml", ".json")
               and not {"node_modules", ".venv", "dist", "__pycache__", ".git"} & set(p.parts) and p.name != ".env"]
    leaks = [str(p.relative_to(PROJECT_ROOT)) for p in sources
             if any(v in p.read_text(encoding="utf-8", errors="ignore") for v in real)]
    check("credentials from .env appear in no project file", not leaks, str(leaks) if real else "no .env credentials to check")
    example = (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")
    check(".env.example leaves the credentials empty",
          "DEMO_USERNAME=\n" in example and "DEMO_PASSWORD=\n" in example)

    shutil.rmtree(TMP, ignore_errors=True)
    print(f"\n{len(passed)} passed, {len(failed)} failed")
    for f in failed:
        print("  FAILED:", f)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
