# SecureShip threat model

This model covers the hardened app in `/secure`. The sibling `/vulnerable` app
is the teaching target used to demonstrate each threat being realized.

## Assets

- **User credentials and password hashes** — registered in SQLite, hashed with bcrypt.
- **JWT signing secret** — supplied only through the `JWT_SECRET` environment variable.
- **Order records** — item names and free-text notes belonging to a specific user.
- **Uploaded files** — user-supplied documents stored on disk or in a private bucket.
- **API availability** — login and order endpoints must remain usable.
- **Structured logs** — operational records that must not contain secrets or raw user notes.

## Trust boundaries

1. **Internet → Flask API.** Requests are fully untrusted: JSON bodies, query
   strings, path parameters, uploaded filenames and URLs can all be attacker-controlled.
2. **Flask API → identity provider (the JWT secret).** The secret crosses from the
   deployment environment into the process; it must never be logged or returned.
3. **Flask API → SQLite.** Only parameterized SQL crosses this boundary; no raw
   user string may become SQL text.
4. **Flask API → file storage / S3.** Filenames and bytes are untrusted. The app
   sanitizes names, restricts extensions and size, while Terraform keeps the bucket
   private and encrypted.
5. **Flask API → outbound HTTP.** A URL supplied by a user is untrusted. The
   secure app allows only an explicit hostname allowlist and rejects addresses that
   resolve to private or reserved IP space.

## STRIDE table

| STRIDE | Threat | Example in this app | Mitigation in `/secure` |
| --- | --- | --- | --- |
| **Spoofing** | Attacker forges or steals an identity token. | Signing an admin JWT with the weak secret `supersecret123` and calling `/admin/audit`. | Long env-provided HS256 secret, explicit algorithm list, required `exp` claim, 15-minute tokens; bcrypt hashes; client-chosen roles ignored. (`FIX-04`) |
| **Tampering** | Attacker changes data they do not own or injects code into stored data. | Editing another user's order id, or storing `<script>` in a note that is later rendered. | Ownership predicate `owner_id = ?` on every order read, output escaping with `markupsafe.escape`, parameterized SQL. (`FIX-01`, `FIX-02`, `FIX-03`) |
| **Repudiation** | User denies performing an action and there is no reliable record. | Repeated failed logins or an RBAC denial with no audit trail. | Structured JSON logging with timestamp, level and message; authentication and authorization decisions are logged. |
| **Information disclosure** | Sensitive data leaks in responses or errors. | `/debug/config` returning the API key/JWT secret, or a traceback containing a database password. | Debug endpoint returns only `{"status":"ok"}`; error handler returns a generic message and logs details privately; security headers (CSP, HSTS, nosniff, Referrer-Policy) reduce browser-side leakage. (`FIX-08`, `FIX-10`, `FIX-11`) |
| **Denial of service** | Attacker exhausts a resource. | Brute-force login without limit, or an oversized upload. | Flask-Limiter caps login at five attempts per minute; `MAX_CONTENT_LENGTH` caps uploads at 1 MB; outbound fetches use a timeout and no redirects. (`FIX-05`, `FIX-09`) |
| **Elevation of privilege** | Normal user gains admin capability or code execution. | Registering with `role=admin`, or unpickling a crafted blob that writes a file. | Role is always `user` at registration and `/admin/audit` enforces the signed role; `/deserialize` accepts JSON only and rejects pickle blobs. (`FIX-04`, `FIX-06`) |

SSRF and path traversal map most directly to Information Disclosure and
Elevation of Privilege: the SSRF allowlist plus private-IP blocking prevents the
API from reading internal services (`FIX-05`), and `secure_filename` with an
extension allowlist prevents reading or writing outside the upload directory
(`FIX-07`).

## Data-flow diagram

```mermaid
flowchart LR
    subgraph Untrusted["Trust boundary: Internet (untrusted client)"]
        User["Browser / API client<br/>JSON, query strings, files, URLs"]
    end

    subgraph App["Trust boundary: Flask application"]
        API["/secure Flask API<br/>authz, validation, escaping, rate limit"]
        JWT["JWT_SECRET from environment<br/>(never logged or returned)"]
        LOG["Structured JSON logs"]
    end

    subgraph Storage["Trust boundary: storage"]
        DB[("SQLite<br/>bcrypt hashes + orders")]
        FS[("Uploads<br/>private bucket / local dir")]
    end

    Ext["Allowlisted external API<br/>example.com over HTTPS"]

    User -->|"HTTPS request"| API
    JWT -->|"sign / verify tokens"| API
    API -->|"parameterized SQL"| DB
    API -->|"sanitized name, extension and size check"| FS
    API -->|"private-IP blocking, no redirects"| Ext
    API -->|"generic messages only"| LOG
    LOG --> User
```
