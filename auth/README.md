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

## OAuth callback URLs

Register these exact redirect URIs in the provider consoles:

- Discord: `${BETTER_AUTH_URL}/api/auth/callback/discord`
- Google: `${BETTER_AUTH_URL}/api/auth/callback/google`

For the current deployment (`https://pool.glyphq.org`):

- `https://pool.glyphq.org/api/auth/callback/discord`
- `https://pool.glyphq.org/api/auth/callback/google`

Set both pairs in `/opt/glyph-pool/.env`; the buttons return a typed error until
the provider credentials are present. Username/password does not depend on
either provider.

## Session behavior

The production cookie is `__Secure-better-auth.session_token` (Secure/HttpOnly).
The governance ballot endpoint accepts both that cookie and the non-secure local
development name.
