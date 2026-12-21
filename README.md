# Workday MCP server

Read-only access to Workday from Claude. Workday decides who can see what; this server only relays
the signed-in user's own access.

## Run

```bash
pip install -r requirements.txt
cp .env.example .env        # fill in
python main.py              # MCP endpoint: <PUBLIC_URL>/mcp   health: /healthz
pip install -r requirements-dev.txt && pytest -q
```

Docker: `docker build -t workday-mcp . && docker run --env-file .env -p 8000:8000 workday-mcp`
Start command on any platform: `python main.py` (set `HOST=0.0.0.0` if not using the Dockerfile).

## Layout: one concern per place

```
main.py                     entry point: load config, configure logging, run
app/
  config.py                 ALL environment / .env reading. Validated, immutable Settings. Fails fast.
  errors.py                 the only errors a user may see (everything else becomes a generic message)
  audit.py                  one JSON audit line per tool call (no tokens, no data, hashed ids)
  logging_setup.py          stdout logging
  ratelimit.py              RateLimiter protocol + in-memory sliding window (swap for Redis later)
  server.py                 composition root: wires everything together (create_app)

  auth/                     AUTHENTICATION
    provider.py               OAuth server Claude talks to (registration, /authorize, /token)
    workday_oauth.py          talks to Workday's OAuth endpoints (authorize URL, code exchange, refresh)
    workday_tokens.py         keeps each user's Workday token valid (refresh, locking, reconnect)
    stores.py                 where sessions/tokens live (in-memory now; Postgres in Step 3)
    routes.py                 /workday/callback
    mcp_settings.py           SDK auth settings (scopes, discovery metadata)
    pkce.py                   PKCE helper

  workday/                  API CALLS (read-only)
    routes.py                 allowlist of every endpoint we may call
    validation.py             strict input patterns, paging limits
    client.py                 GET-only client: retries, timeouts, status -> safe error mapping
    shaping.py                size caps on what goes back to the model

  tools/                    WHAT CLAUDE SEES
    runner.py                 shared path: auth -> validate -> rate limit -> call -> shape -> audit -> errors
    profile.py staffing.py organization.py timeoff.py payroll.py     one file per tool group
tests/                      mocked-Workday end-to-end tests (OAuth chain, MCP protocol, attacks, failures)
TOOLS.md                    Workday scopes and security domains per tool group (for your Workday admin)
```

## Common changes

| I want to... | Change |
|---|---|
| add a setting | `app/config.py` only |
| add a Workday read | a `Route` in `app/workday/routes.py`, a tool in `app/tools/<group>.py`, a row in `TOOLS.md` |
| turn a tool group on/off | `WORKDAY_ENABLED_TOOL_GROUPS` (payroll is opt-in) |
| change rate limits | `RATE_LIMIT_PER_MINUTE`, or a new class in `app/ratelimit.py` |
| move sessions to a database | replace `app/auth/stores.py` (same methods); encrypt Workday tokens there |
| change what gets audited | `app/audit.py` and the `finally` block in `app/tools/runner.py` |