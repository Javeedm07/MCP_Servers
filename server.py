<<<<<<< HEAD
"""
Workday MCP server with MCP-side OAuth.

Two OAuth relationships, chained together:

    Claude  --(1) OAuth with DCR + PKCE-->  THIS SERVER  --(2) OAuth + PKCE-->  Workday

  (1) Claude registers itself (dynamic client registration), sends the user to
      /authorize on this server, and later swaps a code for a token at /token.
      The SDK provides those endpoints; WorkdayBackedProvider supplies the logic.
  (2) Inside /authorize we redirect the user to Workday to sign in. Workday
      sends them back to /workday/callback. We keep the Workday tokens
      server-side, mint our OWN code/tokens for Claude, and redirect back.

Claude never sees Workday tokens. Each MCP access token maps to one Workday
session, so every tool call runs as the signed-in user, with their permissions.

Single-process, in-memory sketch: restarting loses all sessions, and running
several workers breaks it. Swap the dicts for a database/Redis (encrypt the
Workday tokens at rest) before real use.

Run:  python server.py        MCP endpoint: <PUBLIC_URL>/mcp
"""

import base64
import hashlib
import os
import secrets
import time
from dataclasses import dataclass
from urllib.parse import urlencode, urlparse

import httpx
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    RefreshToken,
    construct_redirect_uri,
)
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyHttpUrl
from starlette.requests import Request
from starlette.responses import PlainTextResponse, RedirectResponse, Response

# --- Config ------------------------------------------------------------------
# Public HTTPS base URL of THIS server, e.g. https://abc123.ngrok.app (no trailing slash).
PUBLIC_URL = os.environ["PUBLIC_URL"].rstrip("/")
PORT = int(os.environ.get("PORT", "8000"))

# From your Workday "Register API Client" page.
WD_CLIENT_ID = os.environ["WORKDAY_CLIENT_ID"]
WD_CLIENT_SECRET = os.environ.get("WORKDAY_CLIENT_SECRET")  # unset for a PKCE-only client
WD_AUTHORIZE_URL = os.environ["WORKDAY_AUTHORIZATION_ENDPOINT"]
WD_TOKEN_URL = os.environ["WORKDAY_TOKEN_ENDPOINT"]
WD_API_BASE = os.environ["WORKDAY_API_BASE"].rstrip("/")  # e.g. https://<host>/ccx/api/v1/<tenant>
WD_SCOPE = os.environ.get("WORKDAY_SCOPE", "")  # only if your client needs scopes in the request

# Register THIS exact URL as a Redirection URI on the Workday API client.
WD_REDIRECT_URI = f"{PUBLIC_URL}/workday/callback"

MCP_SCOPE = "workday"
ACCESS_TTL = 3600  # seconds, MCP access tokens
REFRESH_TTL = 30 * 24 * 3600  # seconds, MCP refresh tokens
CODE_TTL = 300  # seconds, MCP authorization codes
PENDING_TTL = 600  # seconds, time allowed to sign in at Workday


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode()).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


@dataclass
class PendingLogin:
    """An /authorize request waiting for the user to finish signing in at Workday."""

    client_id: str
    params: AuthorizationParams
    wd_verifier: str
    expires_at: float


@dataclass
class WorkdaySession:
    access_token: str
    refresh_token: str | None
    expires_at: float


class WorkdayBackedProvider:
    """OAuthAuthorizationServerProvider whose login step is 'sign in at Workday'."""

    def __init__(self) -> None:
        self.clients: dict[str, OAuthClientInformationFull] = {}
        self.pending: dict[str, PendingLogin] = {}  # workday state -> pending login
        self.codes: dict[str, AuthorizationCode] = {}
        self.access_tokens: dict[str, AccessToken] = {}
        self.refresh_tokens: dict[str, RefreshToken] = {}
        self.sessions: dict[str, WorkdaySession] = {}  # session id (= token subject)

    # -- client registration (Claude registers itself here) ---------------------
    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        return self.clients.get(client_id)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        if client_info.client_id:
            self.clients[client_info.client_id] = client_info

    # -- step 1: Claude -> /authorize -> bounce the user to Workday --------------
    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        self._gc()
        wd_state = secrets.token_urlsafe(32)
        verifier, challenge = _pkce_pair()
        self.pending[wd_state] = PendingLogin(
            client_id=client.client_id or "",
            params=params,
            wd_verifier=verifier,
            expires_at=time.time() + PENDING_TTL,
        )
        query = {
            "response_type": "code",
            "client_id": WD_CLIENT_ID,
            "redirect_uri": WD_REDIRECT_URI,
            "state": wd_state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        if WD_SCOPE:
            query["scope"] = WD_SCOPE
        return f"{WD_AUTHORIZE_URL}?{urlencode(query)}"

    # -- step 2 happens in /workday/callback (below), which calls this ----------
    async def complete_workday_login(self, wd_state: str, wd_code: str | None) -> str:
        """Finish the Workday leg. Returns the URL to send the user back to Claude with."""
        login = self.pending.pop(wd_state, None)
        if login is None or login.expires_at < time.time():
            raise ValueError("Unknown or expired login attempt.")
        params = login.params
        redirect = str(params.redirect_uri)

        if not wd_code:
            return construct_redirect_uri(redirect, error="access_denied", state=params.state)

        form = {
            "grant_type": "authorization_code",
            "code": wd_code,
            "redirect_uri": WD_REDIRECT_URI,
            "client_id": WD_CLIENT_ID,
            "code_verifier": login.wd_verifier,
        }
        if WD_CLIENT_SECRET:
            form["client_secret"] = WD_CLIENT_SECRET
        async with httpx.AsyncClient(timeout=30) as http:
            resp = await http.post(WD_TOKEN_URL, data=form)
        if resp.status_code != 200:
            return construct_redirect_uri(redirect, error="server_error", state=params.state)

        body = resp.json()
        session_id = secrets.token_urlsafe(24)
        self.sessions[session_id] = WorkdaySession(
            access_token=body["access_token"],
            refresh_token=body.get("refresh_token"),
            expires_at=time.time() + int(body.get("expires_in", 3600)),
        )
        code = secrets.token_urlsafe(32)
        self.codes[code] = AuthorizationCode(
            code=code,
            scopes=params.scopes or [MCP_SCOPE],
            expires_at=time.time() + CODE_TTL,
            client_id=login.client_id,
            code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            resource=params.resource,
            subject=session_id,
        )
        return construct_redirect_uri(redirect, code=code, state=params.state)

    # -- step 3: Claude -> /token ------------------------------------------------
    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        code = self.codes.get(authorization_code)
        if code is None or code.client_id != client.client_id or code.expires_at < time.time():
            return None
        return code

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        self.codes.pop(authorization_code.code, None)  # single use
        return self._issue(
            client.client_id or "",
            authorization_code.scopes,
            authorization_code.subject or "",
            authorization_code.resource,
        )

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        rt = self.refresh_tokens.get(refresh_token)
        if rt is None or rt.client_id != client.client_id:
            return None
        if rt.expires_at is not None and rt.expires_at < time.time():
            return None
        return rt

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]
    ) -> OAuthToken:
        self.refresh_tokens.pop(refresh_token.token, None)  # rotate
        return self._issue(
            client.client_id or "",
            scopes or refresh_token.scopes,
            refresh_token.subject or "",
            refresh_token.resource,
        )

    # -- verifying and revoking MCP tokens ---------------------------------------
    async def load_access_token(self, token: str) -> AccessToken | None:
        at = self.access_tokens.get(token)
        if at is None:
            return None
        if at.expires_at is not None and at.expires_at < time.time():
            self.access_tokens.pop(token, None)
            return None
        if at.subject not in self.sessions:
            return None
        return at

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        """Drop the whole Workday session behind the token."""
        subject = token.subject
        self.access_tokens = {k: v for k, v in self.access_tokens.items() if v.subject != subject}
        self.refresh_tokens = {k: v for k, v in self.refresh_tokens.items() if v.subject != subject}
        if subject:
            self.sessions.pop(subject, None)

    # -- helpers ----------------------------------------------------------------
    def _issue(self, client_id: str, scopes: list[str], session_id: str, resource: str | None) -> OAuthToken:
        now = int(time.time())
        access = secrets.token_urlsafe(32)
        refresh = secrets.token_urlsafe(32)
        self.access_tokens[access] = AccessToken(
            token=access,
            client_id=client_id,
            scopes=scopes,
            expires_at=now + ACCESS_TTL,
            resource=resource,
            subject=session_id,
        )
        self.refresh_tokens[refresh] = RefreshToken(
            token=refresh,
            client_id=client_id,
            scopes=scopes,
            expires_at=now + REFRESH_TTL,
            resource=resource,
            subject=session_id,
        )
        return OAuthToken(
            access_token=access,
            token_type="Bearer",
            expires_in=ACCESS_TTL,
            scope=" ".join(scopes),
            refresh_token=refresh,
        )

    def _gc(self) -> None:
        now = time.time()
        self.pending = {k: v for k, v in self.pending.items() if v.expires_at >= now}
        self.codes = {k: v for k, v in self.codes.items() if v.expires_at >= now}

    async def workday_bearer(self, session_id: str) -> str:
        """A valid Workday access token for this session, refreshing it if needed."""
        s = self.sessions.get(session_id)
        if s is None:
            raise PermissionError("No Workday session. Disconnect and reconnect the connector.")
        if s.expires_at - 30 > time.time():
            return s.access_token
        if not s.refresh_token:
            raise PermissionError("Workday session expired. Disconnect and reconnect the connector.")
        form = {"grant_type": "refresh_token", "refresh_token": s.refresh_token, "client_id": WD_CLIENT_ID}
        if WD_CLIENT_SECRET:
            form["client_secret"] = WD_CLIENT_SECRET
        async with httpx.AsyncClient(timeout=30) as http:
            resp = await http.post(WD_TOKEN_URL, data=form)
        if resp.status_code != 200:
            self.sessions.pop(session_id, None)
            raise PermissionError("Workday refused the refresh. Disconnect and reconnect the connector.")
        body = resp.json()
        s.access_token = body["access_token"]
        s.refresh_token = body.get("refresh_token", s.refresh_token)
        s.expires_at = time.time() + int(body.get("expires_in", 3600))
        return s.access_token


provider = WorkdayBackedProvider()

mcp = MCPServer(
    "Workday MCP",
    version="0.2.0",
    auth_server_provider=provider,
    auth=AuthSettings(
        issuer_url=AnyHttpUrl(PUBLIC_URL),
        resource_server_url=AnyHttpUrl(f"{PUBLIC_URL}/mcp"),
        client_registration_options=ClientRegistrationOptions(
            enabled=True,
            valid_scopes=[MCP_SCOPE],
            default_scopes=[MCP_SCOPE],
        ),
        required_scopes=[MCP_SCOPE],
        # Every token is minted and checked by this same server (random strings in our own
        # store), so they can only ever be valid for this server. Nothing to cross-check.
        validate_token_resource=False,
    ),
)


@mcp.custom_route("/workday/callback", methods=["GET"])
async def workday_callback(request: Request) -> Response:
    q = request.query_params
    try:
        back_to_claude = await provider.complete_workday_login(q.get("state", ""), q.get("code"))
    except ValueError:
        return PlainTextResponse("This sign-in link is invalid or expired. Start again from Claude.", status_code=400)
    return RedirectResponse(back_to_claude, status_code=302)


@mcp.tool()
async def get_my_profile() -> dict:
    """Return the signed-in worker's basic profile from Workday."""
    token = get_access_token()  # the MCP token on THIS request
    if token is None or not token.subject:
        raise PermissionError("Not authenticated.")
    bearer = await provider.workday_bearer(token.subject)
    async with httpx.AsyncClient(timeout=30) as http:
        resp = await http.get(f"{WD_API_BASE}/workers/me", headers={"Authorization": f"Bearer {bearer}"})
    resp.raise_for_status()
    return resp.json()


if __name__ == "__main__":
    host = urlparse(PUBLIC_URL).netloc
    mcp.run(
        transport="streamable-http",
        host="127.0.0.1",
        port=PORT,
        # Needed when requests arrive via a tunnel/proxy with your public hostname.
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[host, f"127.0.0.1:{PORT}", f"localhost:{PORT}"],
            allowed_origins=[PUBLIC_URL, "https://claude.ai"],
        ),
    )
=======
"""
Workday MCP server with MCP-side OAuth.

Two OAuth relationships, chained together:

    Claude  --(1) OAuth with DCR + PKCE-->  THIS SERVER  --(2) OAuth + PKCE-->  Workday

  (1) Claude registers itself (dynamic client registration), sends the user to
      /authorize on this server, and later swaps a code for a token at /token.
      The SDK provides those endpoints; WorkdayBackedProvider supplies the logic.
  (2) Inside /authorize we redirect the user to Workday to sign in. Workday
      sends them back to /workday/callback. We keep the Workday tokens
      server-side, mint our OWN code/tokens for Claude, and redirect back.

Claude never sees Workday tokens. Each MCP access token maps to one Workday
session, so every tool call runs as the signed-in user, with their permissions.

Single-process, in-memory sketch: restarting loses all sessions, and running
several workers breaks it. Swap the dicts for a database/Redis (encrypt the
Workday tokens at rest) before real use.

Run:  python server.py        MCP endpoint: <PUBLIC_URL>/mcp
"""

import base64
import hashlib
import os
import secrets
import time
from dataclasses import dataclass
from urllib.parse import urlencode, urlparse

import httpx
from dotenv import load_dotenv
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    RefreshToken,
    construct_redirect_uri,
)
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyHttpUrl
from starlette.requests import Request
from starlette.responses import PlainTextResponse, RedirectResponse, Response

# --- Config ------------------------------------------------------------------
load_dotenv()  # reads a .env file next to where you run the server; real env vars take priority

# Public HTTPS base URL of THIS server, e.g. https://abc123.ngrok.app (no trailing slash).
PUBLIC_URL = os.environ["PUBLIC_URL"].rstrip("/")
PORT = int(os.environ.get("PORT", "8000"))  # Render sets PORT for you
# Bind address. Safe default for local runs; containers/platforms set HOST=0.0.0.0
# (the Dockerfile does this). Platform-neutral: nothing here knows where it is hosted.
HOST = os.environ.get("HOST", "127.0.0.1")

# From your Workday "Register API Client" page.
WD_CLIENT_ID = os.environ["WORKDAY_CLIENT_ID"]
WD_CLIENT_SECRET = os.environ.get("WORKDAY_CLIENT_SECRET")  # unset for a PKCE-only client
WD_AUTHORIZE_URL = os.environ["WORKDAY_AUTHORIZATION_ENDPOINT"]
WD_TOKEN_URL = os.environ["WORKDAY_TOKEN_ENDPOINT"]
WD_API_BASE = os.environ["WORKDAY_API_BASE"].rstrip("/")  # e.g. https://<host>/ccx/api/v1/<tenant>
WD_SCOPE = os.environ.get("WORKDAY_SCOPE", "")  # only if your client needs scopes in the request

# Register THIS exact URL as a Redirection URI on the Workday API client.
WD_REDIRECT_URI = f"{PUBLIC_URL}/workday/callback"

MCP_SCOPE = "workday"
ACCESS_TTL = 3600  # seconds, MCP access tokens
REFRESH_TTL = 30 * 24 * 3600  # seconds, MCP refresh tokens
CODE_TTL = 300  # seconds, MCP authorization codes
PENDING_TTL = 600  # seconds, time allowed to sign in at Workday


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode()).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


@dataclass
class PendingLogin:
    """An /authorize request waiting for the user to finish signing in at Workday."""

    client_id: str
    params: AuthorizationParams
    wd_verifier: str
    expires_at: float


@dataclass
class WorkdaySession:
    access_token: str
    refresh_token: str | None
    expires_at: float


class WorkdayBackedProvider:
    """OAuthAuthorizationServerProvider whose login step is 'sign in at Workday'."""

    def __init__(self) -> None:
        self.clients: dict[str, OAuthClientInformationFull] = {}
        self.pending: dict[str, PendingLogin] = {}  # workday state -> pending login
        self.codes: dict[str, AuthorizationCode] = {}
        self.access_tokens: dict[str, AccessToken] = {}
        self.refresh_tokens: dict[str, RefreshToken] = {}
        self.sessions: dict[str, WorkdaySession] = {}  # session id (= token subject)

    # -- client registration (Claude registers itself here) ---------------------
    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        return self.clients.get(client_id)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        if client_info.client_id:
            self.clients[client_info.client_id] = client_info

    # -- step 1: Claude -> /authorize -> bounce the user to Workday --------------
    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        self._gc()
        wd_state = secrets.token_urlsafe(32)
        verifier, challenge = _pkce_pair()
        self.pending[wd_state] = PendingLogin(
            client_id=client.client_id or "",
            params=params,
            wd_verifier=verifier,
            expires_at=time.time() + PENDING_TTL,
        )
        query = {
            "response_type": "code",
            "client_id": WD_CLIENT_ID,
            "redirect_uri": WD_REDIRECT_URI,
            "state": wd_state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        if WD_SCOPE:
            query["scope"] = WD_SCOPE
        return f"{WD_AUTHORIZE_URL}?{urlencode(query)}"

    # -- step 2 happens in /workday/callback (below), which calls this ----------
    async def complete_workday_login(self, wd_state: str, wd_code: str | None) -> str:
        """Finish the Workday leg. Returns the URL to send the user back to Claude with."""
        login = self.pending.pop(wd_state, None)
        if login is None or login.expires_at < time.time():
            raise ValueError("Unknown or expired login attempt.")
        params = login.params
        redirect = str(params.redirect_uri)

        if not wd_code:
            return construct_redirect_uri(redirect, error="access_denied", state=params.state)

        form = {
            "grant_type": "authorization_code",
            "code": wd_code,
            "redirect_uri": WD_REDIRECT_URI,
            "client_id": WD_CLIENT_ID,
            "code_verifier": login.wd_verifier,
        }
        if WD_CLIENT_SECRET:
            form["client_secret"] = WD_CLIENT_SECRET
        async with httpx.AsyncClient(timeout=30) as http:
            resp = await http.post(WD_TOKEN_URL, data=form)
        if resp.status_code != 200:
            return construct_redirect_uri(redirect, error="server_error", state=params.state)

        body = resp.json()
        session_id = secrets.token_urlsafe(24)
        self.sessions[session_id] = WorkdaySession(
            access_token=body["access_token"],
            refresh_token=body.get("refresh_token"),
            expires_at=time.time() + int(body.get("expires_in", 3600)),
        )
        code = secrets.token_urlsafe(32)
        self.codes[code] = AuthorizationCode(
            code=code,
            scopes=params.scopes or [MCP_SCOPE],
            expires_at=time.time() + CODE_TTL,
            client_id=login.client_id,
            code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            resource=params.resource,
            subject=session_id,
        )
        return construct_redirect_uri(redirect, code=code, state=params.state)

    # -- step 3: Claude -> /token ------------------------------------------------
    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        code = self.codes.get(authorization_code)
        if code is None or code.client_id != client.client_id or code.expires_at < time.time():
            return None
        return code

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        self.codes.pop(authorization_code.code, None)  # single use
        return self._issue(
            client.client_id or "",
            authorization_code.scopes,
            authorization_code.subject or "",
            authorization_code.resource,
        )

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        rt = self.refresh_tokens.get(refresh_token)
        if rt is None or rt.client_id != client.client_id:
            return None
        if rt.expires_at is not None and rt.expires_at < time.time():
            return None
        return rt

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]
    ) -> OAuthToken:
        self.refresh_tokens.pop(refresh_token.token, None)  # rotate
        return self._issue(
            client.client_id or "",
            scopes or refresh_token.scopes,
            refresh_token.subject or "",
            refresh_token.resource,
        )

    # -- verifying and revoking MCP tokens ---------------------------------------
    async def load_access_token(self, token: str) -> AccessToken | None:
        at = self.access_tokens.get(token)
        if at is None:
            return None
        if at.expires_at is not None and at.expires_at < time.time():
            self.access_tokens.pop(token, None)
            return None
        if at.subject not in self.sessions:
            return None
        return at

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        """Drop the whole Workday session behind the token."""
        subject = token.subject
        self.access_tokens = {k: v for k, v in self.access_tokens.items() if v.subject != subject}
        self.refresh_tokens = {k: v for k, v in self.refresh_tokens.items() if v.subject != subject}
        if subject:
            self.sessions.pop(subject, None)

    # -- helpers ----------------------------------------------------------------
    def _issue(self, client_id: str, scopes: list[str], session_id: str, resource: str | None) -> OAuthToken:
        now = int(time.time())
        access = secrets.token_urlsafe(32)
        refresh = secrets.token_urlsafe(32)
        self.access_tokens[access] = AccessToken(
            token=access,
            client_id=client_id,
            scopes=scopes,
            expires_at=now + ACCESS_TTL,
            resource=resource,
            subject=session_id,
        )
        self.refresh_tokens[refresh] = RefreshToken(
            token=refresh,
            client_id=client_id,
            scopes=scopes,
            expires_at=now + REFRESH_TTL,
            resource=resource,
            subject=session_id,
        )
        return OAuthToken(
            access_token=access,
            token_type="Bearer",
            expires_in=ACCESS_TTL,
            scope=" ".join(scopes),
            refresh_token=refresh,
        )

    def _gc(self) -> None:
        now = time.time()
        self.pending = {k: v for k, v in self.pending.items() if v.expires_at >= now}
        self.codes = {k: v for k, v in self.codes.items() if v.expires_at >= now}

    async def workday_bearer(self, session_id: str) -> str:
        """A valid Workday access token for this session, refreshing it if needed."""
        s = self.sessions.get(session_id)
        if s is None:
            raise PermissionError("No Workday session. Disconnect and reconnect the connector.")
        if s.expires_at - 30 > time.time():
            return s.access_token
        if not s.refresh_token:
            raise PermissionError("Workday session expired. Disconnect and reconnect the connector.")
        form = {"grant_type": "refresh_token", "refresh_token": s.refresh_token, "client_id": WD_CLIENT_ID}
        if WD_CLIENT_SECRET:
            form["client_secret"] = WD_CLIENT_SECRET
        async with httpx.AsyncClient(timeout=30) as http:
            resp = await http.post(WD_TOKEN_URL, data=form)
        if resp.status_code != 200:
            self.sessions.pop(session_id, None)
            raise PermissionError("Workday refused the refresh. Disconnect and reconnect the connector.")
        body = resp.json()
        s.access_token = body["access_token"]
        s.refresh_token = body.get("refresh_token", s.refresh_token)
        s.expires_at = time.time() + int(body.get("expires_in", 3600))
        return s.access_token


provider = WorkdayBackedProvider()

mcp = MCPServer(
    "Workday MCP",
    version="0.2.0",
    auth_server_provider=provider,
    auth=AuthSettings(
        issuer_url=AnyHttpUrl(PUBLIC_URL),
        resource_server_url=AnyHttpUrl(f"{PUBLIC_URL}/mcp"),
        client_registration_options=ClientRegistrationOptions(
            enabled=True,
            valid_scopes=[MCP_SCOPE],
            default_scopes=[MCP_SCOPE],
        ),
        required_scopes=[MCP_SCOPE],
        # Every token is minted and checked by this same server (random strings in our own
        # store), so they can only ever be valid for this server. Nothing to cross-check.
        validate_token_resource=False,
    ),
)


@mcp.custom_route("/workday/callback", methods=["GET"])
async def workday_callback(request: Request) -> Response:
    q = request.query_params
    try:
        back_to_claude = await provider.complete_workday_login(q.get("state", ""), q.get("code"))
    except ValueError:
        return PlainTextResponse("This sign-in link is invalid or expired. Start again from Claude.", status_code=400)
    return RedirectResponse(back_to_claude, status_code=302)


@mcp.custom_route("/healthz", methods=["GET"])
async def healthz(request: Request) -> Response:
    """Liveness probe for any platform (Docker, Kubernetes, load balancers). No secrets, no Workday call."""
    return PlainTextResponse("ok")


@mcp.tool()
async def get_my_profile() -> dict:
    """Return the signed-in worker's basic profile from Workday."""
    token = get_access_token()  # the MCP token on THIS request
    if token is None or not token.subject:
        raise PermissionError("Not authenticated.")
    bearer = await provider.workday_bearer(token.subject)
    async with httpx.AsyncClient(timeout=30) as http:
        resp = await http.get(f"{WD_API_BASE}/workers/me", headers={"Authorization": f"Bearer {bearer}"})
    resp.raise_for_status()
    return resp.json()


if __name__ == "__main__":
    host = urlparse(PUBLIC_URL).netloc
    mcp.run(
        transport="streamable-http",
        host=HOST,
        port=PORT,
        # Needed when requests arrive via a tunnel/proxy with your public hostname.
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[host, f"127.0.0.1:{PORT}", f"localhost:{PORT}"],
            allowed_origins=[PUBLIC_URL, "https://claude.ai"],
        ),
    )
>>>>>>> 5c3c7618989e2bb18a0e6e7c87c770261ef90b28
