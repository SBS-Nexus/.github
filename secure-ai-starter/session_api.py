"""Minimal WSGI HTTP boundary for synthetic session tests; no login endpoint."""
import json
import re
from session_boundary import Forbidden, Unauthenticated, read_cookie, clear_cookie

TENANT_ROUTE = re.compile(r"/tenants/([A-Za-z0-9_-]{1,64})/context", re.ASCII)


def make_app(boundary, origin):
    """Deployment must set wsgi.url_scheme from trusted transport, not client headers."""
    def app(env, start_response):
        def respond(status, body, extra=()):
            payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
            headers = [
                ("Content-Type", "application/json"),
                ("Content-Length", str(len(payload))),
                ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"),
            ]
            start_response(status, headers + list(extra))
            return [payload]

        if env.get("wsgi.url_scheme") != "https":
            return respond("400 Bad Request", {"error": "secure transport required"})
        path = env.get("PATH_INFO", "")
        method = env.get("REQUEST_METHOD", "")
        match = TENANT_ROUTE.fullmatch(path)
        if match:
            if method != "GET":
                return respond("405 Method Not Allowed", {"error": "method"}, [("Allow", "GET")])
        elif path == "/logout":
            if method != "POST":
                return respond("405 Method Not Allowed", {"error": "method"}, [("Allow", "POST")])
            if env.get("HTTP_ORIGIN") != origin:
                return respond("403 Forbidden", {"error": "origin"})
        else:
            return respond("404 Not Found", {"error": "not found"})

        try:
            token = read_cookie(env.get("HTTP_COOKIE", ""))
            if match:
                context = boundary.context(token, match.group(1))
                return respond("200 OK", {"user_id": context.user_id,
                                          "tenant_id": context.tenant_id,
                                          "role": context.role})
            boundary.logout(token)
            return respond("200 OK", {"logged_out": True}, [("Set-Cookie", clear_cookie())])
        except Unauthenticated:
            return respond("401 Unauthorized", {"error": "authentication required"})
        except Forbidden:
            return respond("403 Forbidden", {"error": "access denied"})
    return app
