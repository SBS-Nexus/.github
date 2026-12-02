import json
import unittest
from io import BytesIO

from session_boundary import (
    SessionBoundary, VerifiedIdentity, Membership, Unauthenticated, Forbidden,
    COOKIE, TTL, session_cookie, token_digest,
)
from session_api import make_app


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.now = 100
        self.identity = VerifiedIdentity("https://idp.example.invalid", "subject-a")
        self.boundary = SessionBoundary(
            {(self.identity.issuer, self.identity.subject): "alice",
             ("https://other.example.invalid", "subject-a"): "bob"},
            {("A", "alice"): Membership("reviewer"),
             ("B", "alice"): Membership("viewer"),
             ("C", "bob"): Membership("admin")},
            clock=lambda: self.now, capacity=4,
        )
        self.origin = "https://app.example.invalid"
        self.app = make_app(self.boundary, self.origin)
        self.token = self.boundary.issue_after_verified_login(self.identity)

    def request(self, path="/tenants/A/context", method="GET", token=None,
                raw=None, origin=None, scheme="https", **headers):
        if raw is None:
            raw = f"{COOKIE}={self.token if token is None else token}"
        env = {"REQUEST_METHOD": method, "PATH_INFO": path,
               "wsgi.url_scheme": scheme, "wsgi.input": BytesIO(),
               "HTTP_COOKIE": raw, **headers}
        if origin is not None:
            env["HTTP_ORIGIN"] = origin
        received = {}
        def start(status, response_headers):
            received.update(status=int(status.split()[0]), headers=dict(response_headers))
        received["body"] = json.loads(b"".join(self.app(env, start)))
        return received

    def test_cookie_and_digest(self):
        cookie = session_cookie(self.token)
        for flag in ("Secure", "HttpOnly", "SameSite=Lax", "Path=/", "Max-Age=900"):
            self.assertIn(flag, cookie)
        self.assertNotIn("Domain=", cookie)
        self.assertIn(token_digest(self.token), self.boundary._sessions)
        self.assertNotIn(self.token, repr(self.boundary._sessions))

    def test_trusted_identity_only(self):
        with self.assertRaises(Unauthenticated):
            self.boundary.issue_after_verified_login({"subject": "subject-a"})
        with self.assertRaises(Unauthenticated):
            self.boundary.issue_after_verified_login(VerifiedIdentity("untrusted", "subject-a"))
        bob = self.boundary.issue_after_verified_login(
            VerifiedIdentity("https://other.example.invalid", "subject-a"))
        self.assertEqual(self.request("/tenants/C/context", token=bob)["body"]["user_id"], "bob")
        self.assertEqual(self.request(token=bob)["status"], 403)

    def test_no_public_login(self):
        self.assertEqual(self.request("/login", method="POST")["status"], 404)

    def test_authorized_context(self):
        response = self.request()
        self.assertEqual(response["status"], 200)
        self.assertEqual(response["body"], {"user_id": "alice", "tenant_id": "A", "role": "reviewer"})
        self.assertEqual(response["headers"]["Cache-Control"], "no-store")
        self.assertEqual(self.request("/tenants/B/context")["body"]["role"], "viewer")

    def test_untrusted_headers_and_foreign_tenant(self):
        self.assertEqual(self.request(HTTP_X_USER_ID="bob", HTTP_X_ROLE="admin",
                                      HTTP_X_TENANT_ID="C")["body"]["role"], "reviewer")
        self.assertEqual(self.request("/tenants/C/context", HTTP_X_ROLE="admin")["status"], 403)

    def test_cookie_rejections(self):
        for raw in ("", f"{COOKIE}=bad", f"{COOKIE}={self.token}; {COOKIE}={self.token}"):
            with self.subTest(raw=raw):
                self.assertEqual(self.request(raw=raw)["status"], 401)
        self.assertEqual(self.request(token="a" * 43)["status"], 401)

    def test_expiry(self):
        self.now += TTL - 1
        self.assertEqual(self.request()["status"], 200)
        self.now += 1
        self.assertEqual(self.request()["status"], 401)

    def test_role_changes_and_membership_revocation(self):
        self.boundary.set_membership("A", "alice", Membership("viewer"))
        self.assertEqual(self.request()["body"]["role"], "viewer")
        self.boundary.set_membership("A", "alice", Membership("viewer", False))
        self.assertEqual(self.request()["status"], 403)
        self.assertEqual(self.request("/tenants/B/context")["status"], 200)

    def test_unknown_role_fails_closed(self):
        self.boundary.set_membership("A", "alice", Membership("unknown"))
        self.assertEqual(self.request()["status"], 403)

    def test_logout_csrf_and_method(self):
        self.assertEqual(self.request("/logout")["status"], 405)
        self.assertEqual(self.request("/logout", method="POST")["status"], 403)
        self.assertEqual(self.request("/logout", method="POST", origin="https://evil.example.invalid")["status"], 403)
        self.assertEqual(self.request()["status"], 200)
        result = self.request("/logout", method="POST", origin=self.origin)
        self.assertEqual(result["status"], 200)
        self.assertIn("Max-Age=0", result["headers"]["Set-Cookie"])
        self.assertEqual(self.request()["status"], 401)

    def test_login_rotates_session(self):
        new = self.boundary.issue_after_verified_login(self.identity, previous_token=self.token)
        self.assertNotEqual(new, self.token)
        self.assertEqual(self.request()["status"], 401)
        self.assertEqual(self.request(token=new)["status"], 200)

    def test_global_deactivation(self):
        second = self.boundary.issue_after_verified_login(self.identity)
        self.boundary.deactivate_user("alice")
        self.assertEqual(self.request()["status"], 401)
        self.assertEqual(self.request(token=second)["status"], 401)
        with self.assertRaises(Unauthenticated):
            self.boundary.issue_after_verified_login(self.identity)

    def test_transport_and_method(self):
        self.assertEqual(self.request(scheme="http", HTTP_X_FORWARDED_PROTO="https")["status"], 400)
        self.assertEqual(self.request(method="POST")["status"], 405)

    def test_capacity_and_expiry_cleanup(self):
        for _ in range(3):
            self.boundary.issue_after_verified_login(self.identity)
        with self.assertRaises(Forbidden):
            self.boundary.issue_after_verified_login(self.identity)
        self.now += TTL
        fresh = self.boundary.issue_after_verified_login(self.identity)
        self.assertEqual(self.request(token=fresh)["status"], 200)


if __name__ == "__main__":
    unittest.main()
