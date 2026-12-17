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
- Treats stored data as untrusted: output size, JSON nesting and collection reads are
  bounded, and invisible or direction-changing characters in keys and values are shown
  as escapes.
- Single static binary, no JavaScript, strict Content-Security-Policy, nothing written
  to disk.

## Quick start (local, no sign-in)

```sh
docker run --rm -d --name valkey -p 6379:6379 valkey/valkey
make run-local            # http://127.0.0.1:8080, everyone sees every key
```

`TVB_AUTH=none` is for local use only: anyone who can reach the server gets the
`*` group's access.

## Image

```
ghcr.io/trickyearlobe/trickyvalkeybrowser:<version>
```

Multi-arch (amd64, arm64), with SBOM and provenance attestations. The image index and
each platform image are signed with cosign (keyless). Verify before use, and deploy by
digest:

```sh
cosign verify ghcr.io/trickyearlobe/trickyvalkeybrowser:<version> \
  --certificate-identity-regexp '^https://github.com/trickyearlobe/TrickyValkeyBrowser/\.github/workflows/release\.yaml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Configuration

All configuration is by environment variable. Any variable marked *secret* can instead
be read from a file named by the same variable with a `_FILE` suffix
(e.g. `TVB_VALKEY_PASSWORD_FILE=/var/run/secrets/valkey/password`).

| Variable | Default | Meaning |
|---|---|---|
| `TVB_ACCESS` | *(required)* | Access policy, see below |
| `TVB_AUTH` | `oidc` | `oidc` or `none` |
| `TVB_PUBLIC_URL` | | External base URL, e.g. `https://keys.example.com`. Must be https. Redirect URI is `<this>/auth/callback` |
| `TVB_ALLOW_INSECURE_HTTP` | `false` | Allow an `http://` public URL (cookies lose `Secure`). Local testing only |
| `TVB_OIDC_ISSUER` | | Issuer URL (discovery is used) |
| `TVB_OIDC_CLIENT_ID` | | Client ID |
| `TVB_OIDC_CLIENT_SECRET` | | *secret*. Client secret (omit for public clients) |
| `TVB_OIDC_SCOPES` | `openid profile email` | Space or comma separated |
| `TVB_OIDC_GROUPS_CLAIM` | `groups` | Claim holding the user's groups (ID token, else userinfo) |
| `TVB_SESSION_KEY` | | *secret*. At least 32 random bytes; encrypts session cookies |
| `TVB_SESSION_TTL` | `1h` | Session lifetime (see *Sessions and sign-out*) |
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
- Only groups named in the policy are kept in the session, so users who belong to many
  groups still fit in a cookie.

### Limits

- String values: the first `TVB_MAX_VALUE_BYTES` bytes are read.
- Collections: up to 500 elements and about 1 MiB are read, in batches. A collection
  whose `MEMORY USAGE` exceeds 8 MiB is not read at all; only its details are shown.
- Rendering: JSON nested deeper than 64 levels is shown as text, and any rendered value
  is capped at 1 MiB.
- At most 4 key listings run at once across all users; each scans a bounded number of
  keys.

Set `GOMEMLIMIT` (e.g. to ~80% of the container memory limit) in production.

## Read-only ACL user

Create a dedicated user limited to exactly the commands the browser uses:

```
ACL SETUSER browser on >CHANGE-ME resetkeys %R~* resetchannels -@all +ping +hello +auth +client|setname +client|setinfo +select +scan +type +pttl +memory|usage +strlen +getrange +hlen +hscan +llen +lrange +scard +sscan +zcard +zrange +xlen +xrevrange
```

`%R~*` grants read access to all keys; narrow it (e.g. `%R~orders:*`) to limit which
values the browser can read. Note that `SCAN` is not filtered by key permissions, so key
*names* outside that pattern can still be listed by the server; the browser's own access
policy is what hides them from users.

## Identity provider setup

Register a confidential OIDC client:

- Redirect URI: `https://<your host>/auth/callback`
- Grant type: authorization code (PKCE S256 is always used)
- Make sure the groups claim is released (often via the `profile` or a `groups` scope)
- Post-logout redirect URI: `https://<your host>/`

## Sessions and sign-out

Sessions are stateless encrypted cookies (`__Host-tvb_session` over https). Signing out
deletes the cookie and then sends the browser to the provider's `end_session_endpoint`
(with `client_id` and `post_logout_redirect_uri`), if it advertises one. A copied
cookie stays valid until it expires, and group changes at the provider take effect at
the next sign-in, so keep `TVB_SESSION_TTL` short.

## Kubernetes

See [`deploy/kubernetes/example.yaml`](deploy/kubernetes/example.yaml) for a Deployment
and Service. Put it behind your usual Ingress with TLS. The container runs as non-root
with a read-only root filesystem.

## Security notes

- Values can contain sensitive data. Grant patterns narrowly and keep sessions short.
- Cookies are AES-256-GCM encrypted, `HttpOnly`, `SameSite=Lax`, `Secure` and
  `__Host-` prefixed. Sign-out refuses cross-site requests.
- Responses are `Cache-Control: no-store` and `Referrer-Policy: no-referrer`, since key
  names appear in URLs. The CSP allows no scripts and restricts forms and framing.
- Errors from Valkey are logged, not shown to users.
- Audit events (`login`, `login_failed`, `logout`, `list_keys`, `view_key`, `denied`) are
  logged as JSON to stdout, including `X-Forwarded-For` for logins.

## Development

```sh
make test               # unit tests
make test-integration   # needs a disposable Valkey on localhost:6379
make build
```

Releases: pushing a `v*` tag on a commit that is on `main` runs the tests and
govulncheck, then builds, pushes and signs the image. Pre-release tags (containing
`-`) do not move `latest`.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
