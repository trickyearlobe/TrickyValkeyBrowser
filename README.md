# TrickyValkeyBrowser

A small, **read-only** web UI for browsing keys and values in [Valkey](https://valkey.io)
(or Redis), with **OpenID Connect** sign-in and **group-based access to key patterns**.

- Browse keys by pattern, search within a pattern, and view values of every core type
  (string, hash, list, set, sorted set, stream) with TTL and memory usage.
- JSON values are pretty-printed with key order and number precision preserved.
  Values written by Spring's `GenericJackson2JsonRedisSerializer` can be shown with or
  without their Jackson type hints (`@class`, `["java.util.ArrayList", [...]]`).
- Sign-in with any OIDC provider (authorization code flow with PKCE). Your provider's
  groups decide which key patterns each person can see.
- Every key view is written to the log as a structured audit event.
- There is no code path that writes to Valkey. Pair it with a read-only ACL user (below)
  for defence in depth.
- Single static binary, no JavaScript, strict Content-Security-Policy, nothing written
  to disk.

## Quick start (local, no sign-in)

```sh
docker run --rm -d --name valkey -p 6379:6379 valkey/valkey
make run-local            # http://127.0.0.1:8080, everyone sees every key
```

`TVB_AUTH=none` is for local use only: anyone who can reach the server gets the
`*` group's access.

## Configuration

All configuration is by environment variable. Any variable marked *secret* can instead
be read from a file named by the same variable with a `_FILE` suffix
(e.g. `TVB_VALKEY_PASSWORD_FILE=/var/run/secrets/valkey/password`).

| Variable | Default | Meaning |
|---|---|---|
| `TVB_ACCESS` | *(required)* | Access policy, see below |
| `TVB_AUTH` | `oidc` | `oidc` or `none` |
| `TVB_PUBLIC_URL` | | External base URL, e.g. `https://keys.example.com`. Redirect URI is `<this>/auth/callback` |
| `TVB_OIDC_ISSUER` | | Issuer URL (discovery is used) |
| `TVB_OIDC_CLIENT_ID` | | Client ID |
| `TVB_OIDC_CLIENT_SECRET` | | *secret*. Client secret (omit for public clients) |
| `TVB_OIDC_SCOPES` | `openid profile email` | Space or comma separated |
| `TVB_OIDC_GROUPS_CLAIM` | `groups` | Claim holding the user's groups (ID token, else userinfo) |
| `TVB_SESSION_KEY` | | *secret*. At least 32 random bytes; encrypts session cookies |
| `TVB_SESSION_TTL` | `8h` | Session lifetime |
| `TVB_VALKEY_ADDR` | `localhost:6379` | Server address |
| `TVB_VALKEY_USERNAME` | | ACL user |
| `TVB_VALKEY_PASSWORD` | | *secret* |
| `TVB_VALKEY_DB` | `0` | Database number |
| `TVB_VALKEY_TLS` | `false` | Use TLS |
| `TVB_VALKEY_TLS_SERVER_NAME` | | Override the verified server name |
| `TVB_MAX_VALUE_BYTES` | `262144` | Largest part of a string value that is read |
| `TVB_PAGE_SIZE` | `100` | Keys per page |
| `TVB_TITLE` | `TrickyValkeyBrowser` | Page title |
| `TVB_LISTEN` | `:8080` | Listen address |
| `TVB_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |

Endpoints without sign-in: `/healthz` (process is up) and `/readyz` (Valkey reachable).

### Access policy

`TVB_ACCESS` maps groups to key patterns:

```
TVB_ACCESS='platform-admins=*;orders-team=orders:*,cart:*;*=public:*'
```

- `group=pattern,pattern`, rules separated by `;`.
- Group `*` matches every signed-in user.
- Patterns support `*` (any run of characters) and `?` (one character). Every other
  character is literal, including `[`, `]` and `\`.
- A user sees the union of the patterns of all their groups. Keys are checked against
  those patterns before anything is read, so a key outside them is never fetched.

## Read-only ACL user

Create a dedicated user that can read keys but not change anything:

```
ACL SETUSER browser on >CHANGE-ME resetkeys %R~* resetchannels -@all +@read +@connection +@keyspace -@write -@dangerous +info +scan +memory|usage
```

`%R~*` grants read access to all keys. Narrow it (e.g. `%R~orders:*`) if the browser
itself should only ever reach part of the keyspace. The browser connects without
client-side caching or cluster discovery, so no other commands are needed.

## Identity provider setup

Register a confidential OIDC client:

- Redirect URI: `https://<your host>/auth/callback`
- Grant type: authorization code (PKCE S256 is always used)
- Make sure the groups claim is released (often via the `profile` or a `groups` scope)
- Optional: allow `https://<your host>/` as a post-logout redirect. Sign-out clears the
  local session and then goes to the provider's `end_session_endpoint` if it has one.

## Kubernetes

See [`deploy/kubernetes/example.yaml`](deploy/kubernetes/example.yaml) for a Deployment
and Service. Put it behind your usual Ingress with TLS. The container runs as non-root
with a read-only root filesystem.

## Security notes

- Values can contain sensitive data. Grant patterns narrowly and keep sessions short.
- Session and login-state cookies are AES-256-GCM encrypted, `HttpOnly`,
  `SameSite=Lax`, and `Secure` when `TVB_PUBLIC_URL` is https.
- Responses are `Cache-Control: no-store` and `Referrer-Policy: no-referrer`, since key
  names appear in URLs.
- Audit events (`login`, `logout`, `list_keys`, `view_key`, `denied`) are logged as JSON
  to stdout.

## Development

```sh
make test               # unit tests
make test-integration   # needs a disposable Valkey on localhost:6379
make build
```

Releases: pushing a `v*` tag builds a multi-arch image, pushes it to Docker Hub and
signs it with cosign (keyless).

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
