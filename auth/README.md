# Glyph Pool auth

BetterAuth service: username/password is the primary method; Discord and
Google are enabled when their OAuth env pairs are present.

Required:
- `DATABASE_URL`
- `BETTER_AUTH_SECRET` (32+ random bytes)
- `BETTER_AUTH_URL` (public origin, e.g. `https://pool.glyphq.org`)
- `BETTER_AUTH_TRUSTED_ORIGINS` (comma-separated)

Optional OAuth:
- `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET`
- `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`

The service owns the `user`, `session`, `account`, `verification` tables from
the platform migration. The pool gateway does not read OAuth tokens; it will
validate short-lived pool API keys separately.
