"""Synthetic server-side policy boundary. No network or provider calls."""
from dataclasses import dataclass

class Denied(ValueError):
    """Policy rejection; never include private content in the error."""

@dataclass(frozen=True)
class Principal:
    tenant: str
    role: str

@dataclass(frozen=True)
class Chunk:
    tenant: str
    classification: str
    text: str

ALLOWED_MODELS = frozenset({("synthetic", "example-model")})
READ_TOOLS = frozenset({"search"})
WRITE_TOOLS = frozenset({"export"})

def authorize_request(principal: Principal, chunks: list[Chunk],
                      provider: str, model: str, token_limit: int) -> list[str]:
    """Principal must be established by trusted authentication/membership code."""
    if not principal.tenant or principal.role not in {"editor", "reviewer"}:
        raise Denied("invalid principal")
    if (provider, model) not in ALLOWED_MODELS:
        raise Denied("unapproved model")
    if type(token_limit) is not int or not 1 <= token_limit <= 2048:
        raise Denied("invalid budget")
    if len(chunks) > 20:
        raise Denied("too much context")
    for chunk in chunks:
        if chunk.tenant != principal.tenant:
            raise Denied("tenant boundary")
        if chunk.classification not in {"public", "internal"}:
            raise Denied("classification boundary")
    if sum(len(chunk.text) for chunk in chunks) > 8000:
        raise Denied("context limit")
    return [chunk.text for chunk in chunks]

def authorize_tool(principal: Principal, tool: str, target_tenant: str,
                   approved: bool = False) -> None:
    """Approval is a trusted server-side fact, never a model-supplied value."""
    if not principal.tenant or target_tenant != principal.tenant:
        raise Denied("tenant boundary")
    if principal.role not in {"editor", "reviewer"}:
        raise Denied("role boundary")
    if tool in READ_TOOLS:
        return
    if tool in WRITE_TOOLS and principal.role == "reviewer" and approved is True:
        return
    raise Denied("tool boundary")
