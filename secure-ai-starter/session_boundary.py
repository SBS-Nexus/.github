"""Single-process synthetic IAM reference. No public login or real OIDC adapter."""
from dataclasses import dataclass
from hashlib import sha256
import re
import secrets
from threading import RLock
from time import monotonic

COOKIE = "__Host-sbs_session"
TTL = 900
ROLES = frozenset({"viewer", "reviewer", "admin"})
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)


class Unauthenticated(Exception):
    pass


class Forbidden(Exception):
    pass


@dataclass(frozen=True)
class VerifiedIdentity:
    """Only trusted, independently verified IdP callback code may construct this."""
    issuer: str
    subject: str


@dataclass(frozen=True)
class Membership:
    role: str
    active: bool = True


@dataclass(frozen=True)
class TenantContext:
    user_id: str
    tenant_id: str
    role: str


@dataclass(frozen=True)
class Session:
    user_id: str
    expires_at: float


def token_digest(token):
    if not isinstance(token, str) or not TOKEN.fullmatch(token):
        raise Unauthenticated()
    return sha256(token.encode("ascii")).digest()


def read_cookie(raw):
    if not isinstance(raw, str) or len(raw) > 8192:
        raise Unauthenticated()
    values = []
    for part in raw.split(";"):
        name, sep, value = part.strip().partition("=")
        if name == COOKIE:
            if not sep:
                raise Unauthenticated()
            values.append(value)
    if len(values) != 1:
        raise Unauthenticated()
    token_digest(values[0])
    return values[0]


def session_cookie(token):
    token_digest(token)
    return f"{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={TTL}"


def clear_cookie():
    return f"{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0"


class SessionBoundary:
    """In-memory reference; do not use as a distributed production session store."""

    def __init__(self, identities, memberships, clock=monotonic, capacity=1024):
        self._identities = dict(identities)
        self._memberships = dict(memberships)
        self._active_users = set(self._identities.values())
        self._sessions = {}
        self._clock = clock
        self._capacity = capacity
        self._lock = RLock()

    def issue_after_verified_login(self, identity, previous_token=None):
        """Trusted callback only; not exposed as an HTTP route."""
        if not isinstance(identity, VerifiedIdentity):
            raise Unauthenticated()
        with self._lock:
            user = self._identities.get((identity.issuer, identity.subject))
            if user not in self._active_users:
                raise Unauthenticated()
            now = self._clock()
            self._sessions = {k: v for k, v in self._sessions.items()
                              if v.expires_at > now}
            if previous_token is not None:
                try:
                    self._sessions.pop(token_digest(previous_token), None)
                except Unauthenticated:
                    pass
            if len(self._sessions) >= self._capacity:
                raise Forbidden()
            token = secrets.token_urlsafe(32)
            digest = token_digest(token)
            while digest in self._sessions:
                token = secrets.token_urlsafe(32)
                digest = token_digest(token)
            self._sessions[digest] = Session(user, now + TTL)
            return token

    def _user(self, token):
        digest = token_digest(token)
        session = self._sessions.get(digest)
        if (session is None or session.expires_at <= self._clock()
                or session.user_id not in self._active_users):
            self._sessions.pop(digest, None)
            raise Unauthenticated()
        return session.user_id

    def context(self, token, tenant):
        with self._lock:
            user = self._user(token)
            membership = self._memberships.get((tenant, user))
            if (membership is None or not membership.active
                    or membership.role not in ROLES):
                raise Forbidden()
            return TenantContext(user, tenant, membership.role)

    def logout(self, token):
        with self._lock:
            self._user(token)
            self._sessions.pop(token_digest(token), None)

    def set_membership(self, tenant, user, membership):
        """Trusted administrative operation only."""
        with self._lock:
            self._memberships[(tenant, user)] = membership

    def deactivate_user(self, user):
        """Trusted administrative operation; invalidate existing sessions."""
        with self._lock:
            self._active_users.discard(user)
            self._sessions = {k: v for k, v in self._sessions.items()
                              if v.user_id != user}
