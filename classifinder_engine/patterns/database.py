"""
ClassiFinder — Database & Infrastructure Patterns

Patterns for database connection strings, SSH/PEM private keys, and
infrastructure credentials. These are extremely common in .env files,
docker-compose configs, and code snippets that users paste into LLM chats.

Pattern design notes:
- Connection strings are the most complex patterns here because they combine
  a URL scheme, credentials, host, and database name in one string.
- We use non-greedy matching for passwords in connection strings to avoid
  over-capturing into the host portion.
- Private key detection is structural (BEGIN/END markers) and very reliable.
- .env password patterns rely heavily on context (variable name) because
  the values themselves have no distinctive format.
"""

import base64
import re

from .registry import SecretPattern, register

# ===================================================
# DATABASE CONNECTION STRINGS
# ===================================================

POSTGRES_CONNECTION_STRING = SecretPattern(
    id="postgres_connection_string",
    name="PostgreSQL Connection String (with password)",
    description=(
        "PostgreSQL connection URI containing embedded credentials."
        " Format: postgres://user:password@host:port/database"
    ),
    provider="postgresql",
    severity="high",
    # Source: PostgreSQL libpq connection URI specification.
    #   https://www.postgresql.org/docs/current/libpq-connect.html#LIBPQ-CONNSTRING
    regex=re.compile(
        r"(?P<secret>"
        r"postgres(?:ql)?://"
        r"[^:@\s]{1,64}"  # username
        r":"
        r"[^@\s]{1,128}"  # password (non-greedy up to @)
        r"@"
        r"[^/\s]{1,256}"  # host:port
        r"(?:/[^\s\"']{0,128})?"  # optional /database
        r")",
        re.ASCII,
    ),
    confidence_base=0.92,
    entropy_threshold=0.0,
    context_keywords=[
        "database",
        "DATABASE_URL",
        "postgres",
        "postgresql",
        "db",
        "connection",
    ],
    known_test_values={
        "postgres://user:password@localhost:5432/mydb",
        "postgresql://postgres:postgres@localhost/test",
    },
    recommendation=(
        "Rotate the database password immediately."
        " Use a secrets manager (e.g., AWS Secrets Manager, Vault, Doppler)"
        " to inject credentials at runtime instead of embedding them"
        " in connection strings."
    ),
    tags=["database", "postgresql"],
)


MYSQL_CONNECTION_STRING = SecretPattern(
    id="mysql_connection_string",
    name="MySQL Connection String (with password)",
    description="MySQL connection URI containing embedded credentials.",
    provider="mysql",
    severity="high",
    # Source: MySQL Connector URI specification (mysql:// scheme).
    #   https://dev.mysql.com/doc/refman/8.0/en/connecting-using-uri-or-key-value-pairs.html
    # +pymysql / +mysqlconnector dialect prefixes are SQLAlchemy convention.
    regex=re.compile(
        r"(?P<secret>"
        r"mysql(?:\+pymysql|\+mysqlconnector)?://"
        r"[^:@\s]{1,64}"  # username
        r":"
        r"[^@\s]{1,128}"  # password
        r"@"
        r"[^/\s]{1,256}"  # host:port
        r"(?:/[^\s\"']{0,128})?"  # optional /database
        r")",
        re.ASCII,
    ),
    confidence_base=0.92,
    entropy_threshold=0.0,
    context_keywords=[
        "database",
        "DATABASE_URL",
        "mysql",
        "db",
        "connection",
    ],
    known_test_values={
        "mysql://root:password@localhost:3306/mydb",
        "mysql://user:pass@localhost/test",
    },
    recommendation=(
        "Rotate the database password. Use a secrets manager for credential injection."
    ),
    tags=["database", "mysql"],
)


MONGODB_CONNECTION_STRING = SecretPattern(
    id="mongodb_connection_string",
    name="MongoDB Connection String (with password)",
    description=(
        "MongoDB connection URI containing embedded credentials."
        " Matches both mongodb:// and mongodb+srv:// schemes."
    ),
    provider="mongodb",
    severity="high",
    # Connection string format per the official MongoDB URI spec:
    #   https://www.mongodb.com/docs/manual/reference/connection-string-formats/
    # "mongodb://" and "mongodb+srv://" are vendor-defined URI schemes.
    # Independently composed from the spec.
    regex=re.compile(
        r"(?P<secret>"
        r"mongodb(?:\+srv)?://"
        r"[^:@\s]{1,64}"  # username
        r":"
        r"[^@\s]{1,128}"  # password
        r"@"
        r"[^\s\"']{1,512}"  # host(s) + options (MongoDB can have multiple hosts)
        r")",
        re.ASCII,
    ),
    confidence_base=0.92,
    entropy_threshold=0.0,
    context_keywords=[
        "mongo",
        "mongodb",
        "MONGODB_URI",
        "MONGO_URL",
        "database",
        "atlas",
    ],
    known_test_values={
        "mongodb://user:password@localhost:27017/mydb",
        "mongodb+srv://user:pass@cluster0.example.mongodb.net/test",
    },
    recommendation=(
        "Rotate the database password in your MongoDB instance"
        " or Atlas dashboard."
        " Use environment variables or a secrets manager."
    ),
    tags=["database", "mongodb"],
)


REDIS_CONNECTION_STRING = SecretPattern(
    id="redis_connection_string",
    name="Redis Connection String (with password)",
    description="Redis connection URI containing embedded credentials.",
    provider="redis",
    severity="high",
    # Source: IANA URI scheme registry (redis, rediss).
    #   https://www.iana.org/assignments/uri-schemes/prov/redis
    #   https://www.iana.org/assignments/uri-schemes/prov/rediss
    # rediss:// is the Redis-over-TLS variant. Independently composed from the registration.
    regex=re.compile(
        r"(?P<secret>"
        r"redis(?:s)?://"
        r"(?:[^:@\s]{0,64}:)?"  # optional username:
        r"[^@\s]{1,128}"  # password
        r"@"
        r"[^/\s]{1,256}"  # host:port
        r"(?:/[0-9]{1,2})?"  # optional /db_number
        r")",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,
    context_keywords=["redis", "REDIS_URL", "cache", "REDIS_PASSWORD"],
    known_test_values={
        "redis://:password@localhost:6379/0",
        "redis://default:pass@localhost:6379",
    },
    recommendation=("Rotate the Redis password. Use ACLs and TLS for production Redis instances."),
    tags=["database", "redis"],
)


PASSWORD_IN_URL = SecretPattern(
    id="password_in_url",
    name="Password Embedded in URL",
    description=(
        "Generic URL with embedded user:password credentials."
        " Catches database URLs, API endpoints, and service connections"
        " not covered by specific patterns."
    ),
    provider="generic",
    severity="high",
    # Format per RFC 3986 (URI generic syntax) — userinfo = user:password@.
    #   https://datatracker.ietf.org/doc/html/rfc3986#section-3.2.1
    regex=re.compile(
        r"(?P<secret>"
        r"(?:https?|ftp|amqps?|kafka)://"
        r"[^:@\s]{1,64}"  # username
        r":"
        r"[^@\s]{3,128}"  # password (min 3 chars to reduce false positives)
        r"@"
        r"[^/\s]{1,256}"  # host
        r")",
        re.ASCII,
    ),
    confidence_base=0.80,
    entropy_threshold=2.0,  # filter out trivially simple passwords like "x"
    context_keywords=[
        "url",
        "connection",
        "endpoint",
        "password",
        "credential",
    ],
    known_test_values={
        "https://user:password@example.com",
        "http://admin:admin@localhost",
    },
    recommendation=(
        "Remove embedded credentials from the URL."
        " Use authentication headers or environment variables instead."
    ),
    tags=["database", "generic", "url"],
)


# ===================================================
# .ENV FILE PATTERNS
# ===================================================

ENV_DATABASE_PASSWORD = SecretPattern(
    id="env_database_password",
    name="Database Password in Environment Variable",
    description=(
        "Database password assigned in an .env file or shell export."
        " Matches common variable names like DB_PASSWORD,"
        " DATABASE_PASSWORD, MYSQL_ROOT_PASSWORD, POSTGRES_PASSWORD."
    ),
    provider="generic",
    severity="high",
    # Independently authored — common .env / shell-export variable names for
    # database password assignment. Names sourced from the official Docker
    # images (postgres, mysql, mongo, redis) and PostgreSQL libpq env vars.
    regex=re.compile(
        r"(?P<context_key>"
        r"(?:DB_PASSWORD|DATABASE_PASSWORD|MYSQL_ROOT_PASSWORD|MYSQL_PASSWORD"
        r"|POSTGRES_PASSWORD|PGPASSWORD|MONGO_PASSWORD|REDIS_PASSWORD)"
        r")"
        r"[\s]*[=][\s]*[\"']?"
        r"(?P<secret>[^\s\"'#]{3,128})"  # min 3 chars, stop at whitespace/quotes/comments
        r"[\"']?",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.88,
    entropy_threshold=1.5,  # catch even simple passwords since context is strong
    context_keywords=["password", "database", "db", "env"],
    known_test_values={
        "password",
        "changeme",
        "secret",
        "example",
        "your_password_here",
        "REPLACE_ME",
    },
    recommendation=(
        "Move this password to a secrets manager."
        " Never commit .env files containing real credentials."
    ),
    tags=["database", "env", "password"],
)


# ===================================================
# PRIVATE KEYS
# ===================================================

SSH_PRIVATE_KEY = SecretPattern(
    id="ssh_private_key",
    name="SSH/RSA/EC Private Key",
    description=(
        "PEM-encoded private key block. Matches RSA, EC, DSA,"
        " ED25519, and generic PRIVATE KEY markers."
    ),
    provider="generic",
    severity="critical",
    # Format per RFC 7468 (textual encodings of PKIX, PKCS, and CMS structures)
    #   https://datatracker.ietf.org/doc/html/rfc7468
    # plus the OpenSSH-specific BEGIN OPENSSH PRIVATE KEY marker (PROTOCOL.key).
    regex=re.compile(
        r"(?P<secret>"
        r"-----BEGIN\s"
        r"(?:RSA\s|EC\s|DSA\s|OPENSSH\s|ENCRYPTED\s)?"
        r"PRIVATE\sKEY-----"
        r"[\s\S]{50,5000}?"  # key body, non-greedy, reasonable bounds
        r"-----END\s"
        r"(?:RSA\s|EC\s|DSA\s|OPENSSH\s|ENCRYPTED\s)?"
        r"PRIVATE\sKEY-----"
        r")",
        re.DOTALL,
    ),
    confidence_base=0.98,
    entropy_threshold=0.0,  # structural match, no entropy check needed
    context_keywords=["key", "private", "ssh", "pem", "rsa", "id_rsa"],
    known_test_values=set(),
    recommendation=(
        "Revoke this key immediately. Generate a new key pair and distribute"
        " the new public key to all systems that accepted the old one."
        " If this is an SSH key, remove it from ~/.ssh/authorized_keys"
        " on all servers."
    ),
    tags=["infrastructure", "ssh", "key"],
)


PGP_PRIVATE_KEY = SecretPattern(
    id="pgp_private_key",
    name="PGP Private Key Block",
    description=(
        "OpenPGP private key block delimited by the ASCII-armor"
        " '-----BEGIN PGP PRIVATE KEY BLOCK-----' / '-----END ...-----' markers."
        " A leaked PGP private key allows decryption and signing as its owner."
    ),
    provider="pgp",
    severity="critical",
    # Source: https://www.rfc-editor.org/rfc/rfc4880  (OpenPGP armor headers, RFC 4880 §6.2)
    regex=re.compile(
        r"(?P<secret>-----BEGIN PGP PRIVATE KEY BLOCK-----"
        r"[\s\S]{50,}?"
        r"-----END PGP PRIVATE KEY BLOCK-----)",
        re.DOTALL,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # structural match, no entropy check needed
    context_keywords=["pgp", "gpg", "private", "key", "openpgp"],
    known_test_values={
        "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
        "AbCdEfGhIjKlMnOp\nAbCdEfGhIjKlMnOp\nAbCdEfGhIjKlMnOp\n"
        "AbCdEfGhIjKlMnOp\nAbCdEfGhIjKlMnOp\n"
        "-----END PGP PRIVATE KEY BLOCK-----",
    },
    recommendation=(
        "Revoke this PGP key by publishing a revocation certificate, then generate"
        " a new key pair and distribute the new public key to your correspondents."
    ),
    tags=["infrastructure", "pgp", "key"],
)


# ===================================================
# BASE64-ENCODED PEM PRIVATE KEY (2026-10-23)
# ===================================================

# The same private keys ssh_private_key catches, after one round of base64:
# the form a key takes in a Kubernetes Secret 'data:' field ('tls.key:',
# 'ssh-privatekey:'), a Helm values file or a CI variable. ssh_private_key
# never sees it (it anchors on raw '-----BEGIN'), and the scanner's own
# decode-and-rescan pass skips it too, because a decoded PEM contains
# newlines and decoders.py only rescans printable single-line output.
#
# Base64 encodes in 3-byte groups, so a fixed header encodes to a fixed
# prefix whenever it sits at the start of the encoded value. Every
# alternation below is base64.b64encode('-----BEGIN <LABEL>-----') cut at
# the last fully determined character — through the closing dashes, not
# just the label's first word. Stopping at 'RSA ' or 'DSA ' (as the catalog
# rule does) would also match '-----BEGIN RSA PUBLIC KEY-----'. Public
# keys and certificates ('...BQVUJMSUMg', '...BDRVJUSUZJQ0FURS0') are
# therefore unmatchable by construction.
#
# 'EC PARAMETERS' is included because 'openssl ecparam -genkey' writes the
# parameters block BEFORE the EC private key, so the encoded file opens on
# the parameters header and the key header lands at an arbitrary base64
# alignment. A named-curve parameters block on its own is ~100 encoded
# characters and holds no secret, so that branch demands a 300-character
# body, which only the parameters-plus-key file reaches (single-line
# encodings only; a line-wrapped parameters-first file is not claimed).

def _pem_b64_placeholders() -> set[str]:
    """Base64 of PEM blocks whose body is an obvious placeholder.

    These are what example manifests and docs ship ('tls.key: <b64 of a
    REDACTED block>'). confidence_base 0.95 sits above the 0.85 FP-wordlist
    gate, so they must be pinned explicitly to score as test values.
    """
    labels = (
        "RSA PRIVATE KEY",
        "DSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
    )
    bodies = ("REDACTED", "...", "<your-private-key>", "YOUR_PRIVATE_KEY_HERE", "x" * 64)
    values: set[str] = set()
    for label in labels:
        for body in bodies:
            for tail in ("\n", ""):
                pem = f"-----BEGIN {label}-----\n{body}\n-----END {label}-----{tail}"
                values.add(base64.b64encode(pem.encode("ascii")).decode("ascii"))
    return values


BASE64_ENCODED_PEM_PRIVATE_KEY = SecretPattern(
    id="base64_encoded_pem_private_key",
    name="Base64-Encoded PEM Private Key",
    description=(
        "A PEM private key block (RSA, DSA, EC, PKCS#8, OpenSSH or encrypted"
        " PKCS#8) that has been base64-encoded as a whole, so the value opens"
        " on 'LS0tLS1CRUdJTi' — the encoding of '-----BEGIN'. This is how"
        " private keys are stored in Kubernetes Secret data fields (tls.key,"
        " ssh-privatekey), Helm values and CI/CD variables. Base64 is an"
        " encoding, not encryption: anyone holding the value holds the key."
    ),
    provider="pem",
    severity="critical",
    # Format: RFC 7468 PEM armor ('-----BEGIN <LABEL>-----'), base64-encoded
    # as a whole as in Kubernetes TLS Secrets
    # (https://kubernetes.io/docs/concepts/configuration/secret/#tls-secrets).
    # Candidate surfaced from Nosey Parker's pem.yml (Apache-2.0); every
    # alternation was re-derived from base64.b64encode of the real headers.
    # RFC 7468: https://www.rfc-editor.org/rfc/rfc7468
    regex=re.compile(
        r"(?P<secret>LS0tLS1CRUdJTiB"
        r"(?:"
        r"(?:SU0EgUFJJVkFURSBLRVktLS0t"  # RSA PRIVATE KEY
        r"|EU0EgUFJJVkFURSBLRVktLS0t"  # DSA PRIVATE KEY
        r"|FQyBQUklWQVRFIEtFWS0tLS0t"  # EC PRIVATE KEY
        r"|QUklWQVRFIEtFWS0tLS0t"  # PRIVATE KEY (PKCS#8)
        r"|PUEVOU1NIIFBSSVZBVEUgS0VZLS0t"  # OPENSSH PRIVATE KEY
        r"|FTkNSWVBURUQgUFJJVkFURSBLRVktLS0t"  # ENCRYPTED PRIVATE KEY
        r")"
        # At least 40 body characters, on the header's line or (for output
        # wrapped at 64/76 columns) on the next full line; then every
        # following full-width continuation line, so redaction covers it.
        r"(?=[A-Za-z0-9+/]{40}|[A-Za-z0-9+/]{0,39}\r?\n[A-Za-z0-9+/]{40})"
        r"[A-Za-z0-9+/]*(?:\r?\n[A-Za-z0-9+/]{40,})*"
        r"|FQyBQQVJBTUVURVJTLS0t[A-Za-z0-9+/]{300,}"  # EC PARAMETERS + key
        r")={0,2})",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # structural prefix; the body is a key, not a guess
    context_keywords=[
        "tls.key",
        "ssh-privatekey",
        "private",
        "key",
        "pem",
        "secret",
        "base64",
        "kubernetes",
    ],
    known_test_values=_pem_b64_placeholders(),
    recommendation=(
        "Treat this exactly like a leaked plaintext private key — base64 hides"
        " nothing. Revoke or rotate the key pair (reissue the TLS certificate,"
        " or replace the SSH key and remove it from authorized_keys), then move"
        " the secret out of the manifest or variable into a secret manager or"
        " an encrypted store such as Sealed Secrets or SOPS."
    ),
    tags=["infrastructure", "pem", "key", "base64", "kubernetes"],
)


# ===================================================
# SUPABASE
# ===================================================

SUPABASE_SERVICE_KEY = SecretPattern(
    id="supabase_service_key",
    name="Supabase Service Role Key",
    description=(
        "Supabase service role key — a JWT with the standard HS256 header"
        " (eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9) detected by Supabase context."
        " Bypasses Row Level Security and grants full database access."
    ),
    provider="supabase",
    severity="critical",
    # Vendor-published env var names per Supabase Dashboard > API:
    #   https://supabase.com/docs/guides/api/api-keys
    # JWT format (eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.X.Y) per RFC 7519.
    regex=re.compile(
        r"(?:"
        r"(?:SUPABASE_SERVICE_ROLE_KEY|SUPABASE_KEY|SUPABASE_SECRET|supabase.*service.*key|supabase.*token)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9_-]{20,500}\.[A-Za-z0-9_-]{20,500})"
        r"(?![A-Za-z0-9_\-.])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.92,
    entropy_threshold=0.0,
    context_keywords=[
        "supabase",
        "SUPABASE_SERVICE_ROLE_KEY",
        "SUPABASE_KEY",
        "supabase_url",
        "service_role",
    ],
    known_test_values=set(),
    recommendation=(
        "Rotate this key in the Supabase Dashboard under Settings > API."
        " The service role key bypasses RLS — never expose it client-side."
    ),
    tags=["database", "supabase", "auth"],
)


SUPABASE_SECRET_KEY = SecretPattern(
    id="supabase_secret_key",
    name="Supabase Secret API Key",
    description=(
        "Supabase secret API key — the new-format (2025 API-key migration)"
        " replacement for the legacy service_role JWT. Structure is the literal"
        " 'sb_secret_' prefix, a 22-character base64url random segment, an"
        " underscore, and an 8-character base64url checksum (41 characters"
        " total). Like the service_role key it replaces, it bypasses Row Level"
        " Security and grants full read/write access to the project's database,"
        " storage, and auth admin API, so it is server-side only. The sibling"
        " 'sb_publishable_' (client-safe) and 'sb_temp_' (platform) keys share"
        " the generator but not the prefix, and are excluded by construction."
    ),
    provider="supabase",
    severity="critical",
    # Format taken from Supabase's own self-hosting key-rotation script, which
    # contains the generator verbatim:
    #   generateOpaqueKey(prefix) =
    #     prefix + base64url(randomBytes(17)).slice(0, 22) + "_"
    #            + base64url(sha256(PROJECT_REF + "|" + intermediate)).slice(0, 8)
    # That pins the prefix, the base64url charset [A-Za-z0-9_-], and the exact
    # 22 + "_" + 8 body. Corroborated by the vendor CLI's local-dev default
    # (apps/cli-go/pkg/config/apikeys.go), which is exactly 22 + "_" + 8.
    # Independently authored — no third-party detector was consulted.
    # Source: https://github.com/supabase/supabase/blob/master/docker/utils/rotate-new-api-keys.sh
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>sb_secret_[A-Za-z0-9_-]{22}_[A-Za-z0-9_-]{8})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,  # prefix-anchored + fixed-length checksummed body
    entropy_threshold=0.0,
    context_keywords=[
        "supabase",
        "SUPABASE_SECRET_KEY",
        "sb_secret",
        "service_role",
        "supabase_url",
    ],
    known_test_values={
        # Supabase CLI local-development default (public, shipped in the vendor
        # repo). Built by concatenation so no scannable key literal exists in
        # source — GitHub push protection would otherwise block the public
        # engine push.
        "sb_secret_" + "N7UND0UgjKTVK-Uodkm0Hg" + "_" + "xSvEMPvz",
    },
    recommendation=(
        "Revoke this key in the Supabase Dashboard under Project Settings > API"
        " Keys, then issue a replacement and redeploy the servers that use it."
        " The secret key bypasses Row Level Security — never ship it to a"
        " browser, mobile app, or any client-side bundle. Audit the project's"
        " auth and Postgres logs for unexpected activity since the leak."
    ),
    tags=["database", "supabase", "auth"],
)


# ===================================================
# RABBITMQ
# ===================================================

RABBITMQ_CONNECTION_STRING = SecretPattern(
    id="rabbitmq_connection_string",
    name="RabbitMQ Connection String (with credentials)",
    description=(
        "RabbitMQ connection URI containing embedded credentials."
        " Format: amqp://user:password@host:port/vhost"
        " or amqps:// for TLS connections."
    ),
    provider="rabbitmq",
    severity="high",
    # Source: IANA URI scheme registrations for amqp and amqps.
    #   https://www.iana.org/assignments/uri-schemes/prov/amqp
    #   https://www.iana.org/assignments/uri-schemes/prov/amqps
    regex=re.compile(
        r"(?P<secret>"
        r"amqps?://"
        r"[^:@\s\"']{1,64}"   # username
        r":"
        r"[^@\s\"']{1,128}"   # password
        r"@"
        r"[^\s\"']{1,256}"    # host[:port][/vhost]
        r")",
        re.ASCII,
    ),
    confidence_base=0.92,
    entropy_threshold=0.0,
    context_keywords=["rabbitmq", "amqp", "RABBITMQ_URL", "AMQP_URL", "broker"],
    known_test_values={
        "amqp://user:password@localhost:5672/vhost",
        "amqps://admin:pass@localhost/",
    },
    recommendation=(
        "Rotate the RabbitMQ credentials."
        " Use a secrets manager to inject credentials at runtime"
        " instead of embedding them in connection strings."
    ),
    tags=["database", "rabbitmq", "messaging"],
)


# ===================================================
# JDBC
# ===================================================

JDBC_CONNECTION_STRING = SecretPattern(
    id="jdbc_connection_string",
    name="JDBC Connection String (with credentials)",
    description=(
        "JDBC connection URL containing embedded credentials."
        " Matches both user:password@host format and ?password= / ;password= query params."
    ),
    provider="jdbc",
    severity="high",
    # Source: Java JDBC URL specification (JDBC 4.3, JSR 221).
    regex=re.compile(
        r"(?P<secret>"
        r"jdbc:[a-z][a-z0-9+\-_:]*://"
        r"(?:"
        r"[^:@\s\"']{1,64}:[^@\s\"']{3,128}@[^\s\"']{1,256}"
        r"|"
        r"[^\s\"']*[?;](?:[^\s\"'&;=]*&)?(?:password|passwd)=[^\s\"'&;]+"
        r")"
        r")",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.88,
    entropy_threshold=0.0,
    context_keywords=["jdbc", "datasource", "JDBC_URL", "db_url", "database"],
    known_test_values={
        "jdbc:mysql://root:password@localhost:3306/mydb",
        "jdbc:postgresql://user:pass@localhost:5432/testdb",
        "jdbc:oracle:thin:@//localhost:1521/orcl?password=secret",
    },
    recommendation=(
        "Remove embedded credentials from JDBC URLs."
        " Use a secrets manager or connection pool with credential injection."
    ),
    tags=["database", "jdbc", "java"],
)


# ===================================================
# COUCHBASE
# ===================================================

COUCHBASE_CONNECTION_STRING = SecretPattern(
    id="couchbase_connection_string",
    name="Couchbase Connection String (with credentials)",
    description=(
        "Couchbase connection URI containing embedded credentials."
        " Format: couchbase://user:password@host or couchbases:// for TLS."
    ),
    provider="couchbase",
    severity="high",
    # Source: Couchbase SDK connection string specification.
    #   https://docs.couchbase.com/sdk-api/couchbase-c-client/md_doc_connstr.html
    regex=re.compile(
        r"(?P<secret>"
        r"couchbases?://"
        r"[^:@\s\"']{1,64}"   # username
        r":"
        r"[^@\s\"']{1,128}"   # password
        r"@"
        r"[^\s\"']{1,256}"    # host[:port]
        r")",
        re.ASCII,
    ),
    confidence_base=0.92,
    entropy_threshold=0.0,
    context_keywords=["couchbase", "couchbases", "COUCHBASE_URL", "bucket"],
    known_test_values={
        "couchbase://user:password@localhost",
        "couchbases://admin:secret@cluster.example.com",
    },
    recommendation=(
        "Rotate the Couchbase credentials."
        " Use Couchbase Vault integration or a secrets manager for credential injection."
    ),
    tags=["database", "couchbase"],
)


# ===================================================
# NEON (Batch 10 — 2026-07-06)
# ===================================================

NEON_API_KEY = SecretPattern(
    id="neon_api_key",
    name="Neon API Key",
    description=(
        "Neon (serverless Postgres) API key. Neon issues account, organization,"
        " and project-scoped keys with 'neon_api_key_', 'neon_org_key_', and"
        " 'neon_project_key_' prefixes followed by an alphanumeric body. Prefix-"
        " anchored; grants management access to Neon projects, branches, and"
        " connection details."
    ),
    provider="neon",
    severity="high",
    # Format per https://neon.com/docs/manage/api-keys : keys use documented,
    # example-backed prefixes neon_api_key_ / neon_org_key_ / neon_project_key_
    # followed by an alphanumeric body (example body ~32 chars). Regex
    # independently authored from the vendor docs. confidence_base 0.90.
    # Format per https://neon.com/docs/manage/api-keys
    regex=re.compile(
        r"neon_(?:api_key|org_key|project_key)_"
        r"(?P<secret>[A-Za-z0-9]{24,64})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,
    context_keywords=["neon", "neon.tech", "NEON_API_KEY", "serverless"],
    known_test_values={
        # The captured secret is the body after the neon_<scope>_key_ prefix.
        # Synthetic; concatenated so no scannable secret literal exists in source.
        "AbCdEfGhIjKlMnOpQrStUvWx" + "0123456789",
    },
    recommendation=(
        "Revoke this key in the Neon console under Account Settings > API keys"
        " and issue a replacement for the integration that used it."
    ),
    tags=["database", "neon", "postgres"],
)


# ===================================================
# DATASTAX ASTRA DB (Batch 12 — 2026-07-13; prefix-anchored)
# ===================================================

ASTRA_DB_APPLICATION_TOKEN = SecretPattern(
    id="astra_db_application_token",
    name="DataStax Astra DB Application Token",
    description=(
        "DataStax Astra DB application token — the literal 'AstraCS:' prefix, a"
        " 24-character client-id segment, a ':' separator, and a 64-character"
        " lowercase-hex secret. Grants database and administration access to the"
        " Astra DB organization at the token's role scope. Prefix-anchored on"
        " 'AstraCS:'."
    ),
    provider="datastax",
    severity="critical",
    # Source: https://docs.datastax.com/en/astra-db-serverless/administration/manage-application-tokens.html
    # (DataStax Astra DB docs — application tokens have the form
    # 'AstraCS:<clientId>:<secret>', with a concrete example in the doc).
    # Independently authored — 'AstraCS:' prefix + 24-char id + ':' + 64 hex.
    regex=re.compile(
        r"(?P<secret>AstraCS:[A-Za-z0-9]{24}:[a-f0-9]{64})(?![a-f0-9])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=3.0,
    context_keywords=[
        "astra",
        "AstraCS",
        "datastax",
        "astra_db",
        "ASTRA_DB_APPLICATION_TOKEN",
    ],
    known_test_values={
        # Synthetic — fixed 'A'*24 id + sequential-hex secret, concatenated.
        # Down-scores to ~0.15.
        "AstraCS:" + "A" * 24 + ":" + "0123456789abcdef" * 4,
    },
    recommendation=(
        "Revoke this token in the Astra DB console under Settings > Token"
        " Management and issue a replacement for the application that used it."
    ),
    tags=["database", "datastax", "cassandra"],
)


# ===================================================
# XATA (2026-07-21)
# ===================================================
# Xata (xata.io) API keys are prefix-anchored. Xata's own public Go source
# (xataio/xata, internal/api/key/key.go) defines UserKeyPrefix="xau" and
# OrganizationKeyPrefix="xao", a total MaxLength of 40, and generates the body
# as base62(20 random bytes + 4-byte CRC32) over the alphabet
# "0123456789abcdef...XYZ" — i.e. charset [0-9A-Za-z], 33 characters in
# practice. The sibling key_test.go rejects a 40-char body ("too big"), a
# non-base62 body, and a missing underscore. The catalog's `xau_` claim is
# correct but incomplete: the organization prefix `xao_` must be covered too.
# The published vendor doc page (xata.io/documentation/platform/api-key) does
# not itself specify the format, so the Go source is the citable evidence.

XATA_API_KEY = SecretPattern(
    id="xata_api_key",
    name="Xata API Key",
    description=(
        "Xata (xata.io) API key — the 'xau_' (personal/user) or 'xao_'"
        " (organization) prefix followed by a base62 body of 32-36 characters"
        " (33 in practice: 20 random bytes plus a 4-byte CRC32 checksum,"
        " base62-encoded). Grants API access to the Xata account's databases,"
        " branches, and workspace administration."
    ),
    provider="xata",
    severity="high",
    # Independently authored — prefix-anchored on the vendor's own published
    # prefixes with a bounded base62 body; no third-party detector was copied.
    # Source: https://github.com/xataio/xata/blob/main/internal/api/key/key.go
    # (Xata's own Go source: UserKeyPrefix="xau", OrganizationKeyPrefix="xao",
    # MaxLength=40 total, body = base62(20 random bytes + 4-byte CRC32) over
    # the alphabet [0-9A-Za-z]).
    regex=re.compile(
        r"(?<![0-9A-Za-z])(?P<secret>xa[uo]_[0-9A-Za-z]{32,36})(?![0-9A-Za-z])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=3.0,
    context_keywords=[
        "xata",
        "xata.io",
        "XATA_API_KEY",
        "xau_",
        "xao_",
    ],
    known_test_values={
        # Published fixtures from Xata's own key_test.go — built by string
        # concatenation so no scannable token literal exists in this source.
        "xau_" + "xoWnROvXetYNTeVzfIyA10QcC8UNZufs2",
        "xao_" + "xoWnROvXetYNTeVzfIyA10QcC8UNZufs2",
    },
    recommendation=(
        "Revoke this key in the Xata dashboard (Account Settings > API Keys, or"
        " the organization's key settings for an 'xao_' key) and issue a"
        " replacement. Store it in a secret manager rather than in code or logs."
    ),
    tags=["database", "xata"],
)

COCKROACHDB_CLOUD_API_KEY = SecretPattern(
    id="cockroachdb_cloud_api_key",
    name="CockroachDB Cloud Service Account API Key",
    description=(
        "CockroachDB Cloud service-account API key — the credential the"
        " CockroachDB Cloud API (cockroachlabs.cloud/api/v1), the ccloud CLI,"
        " and the Terraform provider authenticate with. Structure is the"
        " literal 'CCDB1_' version prefix, a 22-character alphanumeric segment,"
        " an underscore, and a 40-character alphanumeric secret (69 characters"
        " total). It carries whatever role the service account holds on the"
        " organization, up to creating and deleting clusters."
    ),
    provider="cockroachdb",
    severity="high",
    # Format measured from the full-length example key published in
    # CockroachDB's own Terraform provider repository
    # (examples/resources/cockroach_api_key/import.sh, repeated in
    # docs/resources/api_key.md): 'CCDB1_' + 22 [A-Za-z0-9] + '_' + 40
    # [A-Za-z0-9], 69 characters total. The CCDB1_ prefix is confirmed
    # independently by cockroachdb/docs
    # (src/current/cockroachcloud/ccloud-reference.md), which shows
    # `ccloud service-account api-key create` emitting 'Secret: CCDB1_...'.
    # No entropy threshold: the 6-character vendor-unique prefix plus the fixed
    # 69-character length carry the signal, and a gate would only add FN risk.
    # Independently authored — no third-party detector was consulted.
    # Source: https://github.com/cockroachdb/terraform-provider-cockroach/blob/main/examples/resources/cockroach_api_key/import.sh
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>CCDB1_[A-Za-z0-9]{22}_[A-Za-z0-9]{40})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,  # prefix-anchored + fixed 69-character length
    entropy_threshold=0.0,
    context_keywords=[
        "cockroach",
        "cockroachdb",
        "cockroachlabs",
        "ccloud",
        "COCKROACH_API_KEY",
        "service_account",
    ],
    known_test_values={
        # The example key published in CockroachDB's own Terraform provider
        # repo (examples/resources/cockroach_api_key/import.sh) — built by
        # string concatenation so no scannable key literal exists in source,
        # which GitHub push protection would otherwise block on the public
        # engine repo.
        "CCDB1_" + "D4zMI3pZTmk5rGrzYqMhbc" + "_" + "NkcXLI8d81Mtx3djD45iwPfgtnaRv0XCh0Z9047K",
    },
    recommendation=(
        "Delete the API key in the CockroachDB Cloud Console under Access"
        " Management > Service Accounts (or with `ccloud service-account"
        " api-key delete`), then issue a replacement and update the ccloud"
        " CLI, Terraform, and CI configurations that use it. Review the"
        " organization's Cloud API audit logs for unexpected cluster, SQL user,"
        " or network-authorization changes since the leak."
    ),
    tags=["database", "cockroachdb", "cloud-api"],
)


MONGODB_ATLAS_SERVICE_ACCOUNT_CLIENT_SECRET = SecretPattern(
    id="mongodb_atlas_service_account_client_secret",
    name="MongoDB Atlas Service Account Client Secret",
    description=(
        "MongoDB Atlas Service Account client secret — the password half of the"
        " OAuth2 client-credentials pair that authenticates to the Atlas"
        " Administration API, the Atlas CLI, and the Terraform provider."
        " Structure is the literal 'mdb_sa_sk_' prefix followed by a 40-character"
        " body (50 characters total). Its companion 'mdb_sa_id_' client ID is the"
        " public username half and is deliberately NOT matched. The secret carries"
        " whatever organization or project roles the service account holds, up to"
        " full control-plane access."
    ),
    provider="mongodb",
    severity="high",
    # Format pinned from MongoDB's OWN first-party secret scanner, mongodb/kingfisher
    # (crates/kingfisher-rules/data/rules/mongodb.yml, rule kingfisher.mongodb.4
    # "MongoDB Atlas Service Account Token"): 'mdb_sa_sk_' + 6 [A-Za-z0-9_-] +
    # 34 alphanumerics, with a live-validation endpoint and a full-length example
    # whose body is exactly 40 characters. Atlas's prose docs publish the prefix but
    # describe the body only as "<random-string>", so the vendor's own key-handling
    # code is the authority here rather than the prose. The narrower 6+34 split is
    # shipped verbatim from that vendor rule rather than widened to a flat 40-char
    # base64url body: the format is not invented here and is not broadened past what
    # MongoDB's own tooling asserts.
    # No entropy threshold: the 10-character vendor-unique prefix plus the fixed
    # 50-character length carry the signal, and a gate would only add FN risk.
    # Regex independently authored; only the format facts were used.
    # Source: https://github.com/mongodb/kingfisher/blob/main/crates/kingfisher-rules/data/rules/mongodb.yml
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>mdb_sa_sk_[A-Za-z0-9_-]{6}[A-Za-z0-9]{34})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,  # prefix-anchored + fixed 50-character length
    entropy_threshold=0.0,
    context_keywords=[
        "mongodb",
        "atlas",
        "service_account",
        "serviceaccount",
        "client_secret",
        "clientSecret",
        "MONGODB_ATLAS_CLIENT_SECRET",
        "cloud.mongodb.com",
    ],
    known_test_values={
        # The example value published in MongoDB's own kingfisher rule file
        # (rule kingfisher.mongodb.4). Built by string concatenation so no
        # scannable key literal exists in source, which GitHub push protection
        # would otherwise block on the public engine repo.
        "mdb_sa_sk_" + "BdIX_j" + "Lzut2WTgglKzKvSgWMDDj5hEoTqdwOyLOL",
    },
    recommendation=(
        "Revoke the client secret in the Atlas UI under Organization Access"
        " Manager > Applications > Service Accounts (or via the Admin API"
        " serviceAccounts/{clientId}/secrets endpoint), then issue a replacement"
        " and update the Atlas CLI profiles, Terraform provider credentials, and"
        " CI configurations that use it. Review the organization's Atlas activity"
        " feed for unexpected cluster, database-user, or IP access-list changes"
        " since the leak, and confirm the service account's roles are still"
        " least-privilege."
    ),
    tags=["database", "mongodb", "atlas", "cloud-api", "service-account"],
)


# ===================================================
# SUPABASE PERSONAL ACCESS TOKEN
# ===================================================

SUPABASE_PERSONAL_ACCESS_TOKEN = SecretPattern(
    id="supabase_personal_access_token",
    name="Supabase Personal Access Token",
    description=(
        "Supabase personal access token — the literal 'sbp_' prefix, an"
        " optional 'oauth_' infix, then exactly 40 lowercase hex characters."
        " This is the MANAGEMENT-plane credential, not a project API key: it"
        " authenticates the Supabase CLI and the Management API as the user"
        " who minted it, across every organization and project that user can"
        " reach. With it an attacker can read and rewrite project"
        " configuration, run arbitrary SQL, mint fresh service-role keys, and"
        " create or delete projects — a strictly wider blast radius than the"
        " project-scoped 'sb_secret_' key. The 'oauth_' infix marks a token"
        " issued through the Supabase OAuth flow rather than the dashboard;"
        " both spellings authenticate identically."
    ),
    provider="supabase",
    severity="critical",
    # Structure comes from Supabase's OWN CLI validator rather than from
    # observed samples — internal/utils declares the token's shape as a
    # fully anchored regexp:
    #     AccessTokenPattern = regexp.MustCompile(`^sbp_(oauth_)?[a-f0-9]{40}$`)
    # so the prefix, the optional 'oauth_' infix, the lowercase-hex alphabet
    # and the exact 40-character width are all vendor-asserted facts. 40
    # lowercase hex is a 20-byte random value; the width is exact, not a
    # measured range.
    #
    # The 'oauth_' infix is NOT optional decoration to drop: a token minted
    # through the Supabase OAuth flow carries it, and a regex without it
    # would silently miss exactly the integration-issued tokens that live in
    # CI configuration. It is spelled as a non-capturing optional group so
    # both forms land under one pattern id.
    #
    # Disjoint from the two Supabase patterns already registered — the
    # project 'sb_secret_' key (base64url body, different prefix) and the
    # service-role key (a JWT). A test pins that none of the three claims
    # another's value.
    #
    # No entropy gate: a fixed-width random hex run is capped at Shannon
    # entropy 4.0 by its 16-symbol alphabet, so any floor a placeholder
    # failed would also sink real tokens.
    # Source: https://pkg.go.dev/github.com/supabase/cli/internal/utils
    regex=re.compile(
        r"(?<![0-9A-Za-z_-])"
        r"(?P<secret>sbp_(?:oauth_)?[a-f0-9]{40})"
        r"(?![a-f0-9])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # fixed-width random hex; a floor could only sink real tokens
    context_keywords=[
        "supabase",
        "SUPABASE_ACCESS_TOKEN",
        "sbp_",
        "management",
        "supabase login",
    ],
    known_test_values={
        # Single-character masks — the redaction shape the CLI docs and
        # screenshots use. confidence_base 0.95 sits above the 0.85
        # FP-wordlist gate (scanner.py:197), so the wordlist never prices
        # these down; they are pinned here and land at ~0.15.
        "sbp_" + "0" * 40,
        "sbp_" + "a" * 40,
        "sbp_" + "f" * 40,
        "sbp_oauth_" + "0" * 40,
    },
    recommendation=(
        "Revoke this token in the Supabase dashboard under Account > Access"
        " Tokens, then issue a replacement and update SUPABASE_ACCESS_TOKEN"
        " wherever the CLI runs — CI workflows, deploy scripts and local"
        " shells. Treat the blast radius as management-plane, not"
        " project-scoped: anything the owning user could reach was reachable,"
        " so also rotate the service-role and secret API keys of every project"
        " in those organizations, and review the projects' Postgres and audit"
        " logs for the exposure window."
    ),
    tags=["database", "supabase", "auth", "management"],
)


# ===================================================
# WIREGUARD PRIVATE / PRE-SHARED KEY (2026-09-07)
# ===================================================

# STRUCTURAL, AND THE FIELD-NAME ANCHOR IS THE WHOLE PATTERN. A Curve25519
# private key is exactly 32 bytes, so `wg genkey` output is always 44 base64
# characters — 43 data characters and one '=' pad. That shape alone is FAR too
# generic to ship: 44-character padded base64 is every SHA-256 digest, every
# 32-byte token and half the values in a Kubernetes secret. The pattern
# therefore never matches a bare key. It requires the literal WireGuard
# configuration field name — 'PrivateKey' or 'PresharedKey' — immediately
# before it, which is the thing that actually identifies the value as a
# WireGuard credential.
#
# 'PublicKey' IS DELIBERATELY NOT MATCHED, and that is not an oversight. A
# WireGuard public key has exactly the same 44-character shape, sits in the
# same file, usually on an adjacent line — and is public by definition. Every
# [Peer] section of every server config carries one. Matching it would make
# this pattern a false-positive generator on precisely the files it is meant to
# read. An explicit true-negative test pins a 'PublicKey = <44-char base64>'
# line as unmatched so the alternation cannot be quietly widened.
#
# PresharedKey is included beside PrivateKey because it is the same 32-byte
# secret shape, is generated by the same `wg genpsk`, and is genuinely secret:
# it is the optional symmetric layer that makes a tunnel post-quantum
# resistant, and losing it removes that protection.
#
# The field name is matched case-sensitively, in WireGuard's own canonical
# spelling. Loosening it to case-insensitive would buy 'privatekey=' at the
# cost of widening a prose-adjacent anchor, and the canonical spelling is what
# `wg-quick`, `wg showconf` and every generator actually emit.

WIREGUARD_PRIVATE_KEY = SecretPattern(
    id="wireguard_private_key",
    name="WireGuard Private or Pre-Shared Key",
    description=(
        "WireGuard private or pre-shared key in a configuration file — the"
        " literal 'PrivateKey' or 'PresharedKey' field name followed by a"
        " 44-character base64 value (43 characters plus one '=' pad, the fixed"
        " encoding of a 32-byte Curve25519 key). A leaked private key lets an"
        " attacker impersonate that peer on the tunnel and decrypt its"
        " traffic. The identically shaped 'PublicKey' field is deliberately not"
        " matched: it is public by definition and sits in the same file."
    ),
    provider="wireguard",
    severity="critical",
    # The 44-character width is protocol-fixed rather than measured: `wg genkey`
    # emits base64 of a 32-byte Curve25519 key, and base64 of 32 bytes is
    # always 43 data characters plus one '=' pad. The 'PrivateKey' /
    # 'PresharedKey' / 'PublicKey' field names are WireGuard's own
    # configuration format. The field-name anchor, the guards, the confidence
    # and the known_test_values are ClassiFinder's own.
    # Source: https://www.wireguard.com/quickstart/
    regex=re.compile(
        r"(?:PrivateKey|PresharedKey)"
        r"[ \t]*=[ \t]*"
        r"""["']?"""
        r"(?P<secret>[A-Za-z0-9+/]{43}=)"
        r"(?![A-Za-z0-9+/=])",
        re.ASCII,
    ),
    # Structural tier: there is no vendor prefix inside the value at all, so
    # the precision is carried entirely by the field-name anchor plus the exact
    # 43+1 width. Still above the 0.85 FP-wordlist gate (scanner.py) so a real
    # key in a config called 'wg-test.conf' is never silently sunk.
    confidence_base=0.90,
    entropy_threshold=0.0,  # masks are pinned below rather than gated on entropy
    context_keywords=[
        "wireguard",
        "wg",
        "PrivateKey",
        "PresharedKey",
        "Interface",
        "Peer",
        "Endpoint",
        "AllowedIPs",
    ],
    known_test_values={
        # Redaction masks in the exact 43+'=' shape, as WireGuard tutorials and
        # sanitised configs render them. confidence_base 0.90 sits above the
        # 0.85 FP-wordlist gate, so they are pinned here and land at ~0.15.
        "A" * 43 + "=",
        "x" * 43 + "=",
        "0" * 43 + "=",
    },
    recommendation=(
        "Treat this peer as compromised. Generate a replacement keypair with"
        " `wg genkey | tee privatekey | wg pubkey > publickey`, install the new"
        " private key on the peer, and update the peer's PublicKey entry on"
        " every other node in the tunnel — a WireGuard key cannot be revoked,"
        " only replaced everywhere it is referenced. If this was a"
        " PresharedKey, regenerate it with `wg genpsk` and update both ends."
        " Assume traffic captured while the key was public is decryptable, and"
        " keep configuration files out of version control."
    ),
    tags=["database", "wireguard", "vpn", "private-key"],
)

# ===================================================
# PRISMA ACCELERATE API KEY — prisma://accelerate.prisma-data.net (2026-10-19)
# ===================================================
# Prisma Accelerate / Prisma Postgres connection string:
#
#   prisma://accelerate.prisma-data.net/?api_key=<JWT>
#   prisma+postgres://accelerate.prisma-data.net/?api_key=<JWT>
#
# Prisma's Accelerate getting-started guide documents the 'prisma://' URL
# (read from DATABASE_URL at runtime, the api_key generated when Accelerate
# is enabled) and states that Prisma Migrate and Introspection work with the
# 'prisma+postgres://' form. The api_key value is a signed JWT
# (eyJ... header.payload.signature) — it alone authorizes queries against
# the project's database through the Accelerate proxy.
#
# THE CO-OCCURRENCE IS THE PATTERN: the literal Accelerate host plus an
# 'api_key=' query parameter holding a JWT. The captured span is the JWT
# alone. COLLISION: the generic jwt_token pattern fires on the same span;
# this provider is non-generic, so dedup keeps this finding and drops
# jwt_token (a test pins it). Segment floors match jwt_token's. Local
# 'prisma dev' URLs (prisma+postgres://localhost:...) are not matched.
#
# Severity critical: the key reads and writes the application database.

PRISMA_ACCELERATE_API_KEY = SecretPattern(
    id="prisma_accelerate_api_key",
    name="Prisma Accelerate API Key",
    description=(
        "Prisma Accelerate / Prisma Postgres API key in connection-string form"
        " — 'prisma://accelerate.prisma-data.net/?api_key=<JWT>' (or"
        " 'prisma+postgres://...'). The JWT api_key authorizes queries against"
        " the project's database through the Accelerate proxy."
    ),
    provider="prisma",
    severity="critical",
    # Template per Prisma's own Accelerate getting-started guide.
    # Source: https://www.prisma.io/docs/accelerate/getting-started
    regex=re.compile(
        r"(?<![A-Za-z0-9+.-])"
        r"prisma(?:\+postgres)?://accelerate\.prisma-data\.net/?\?"
        r"(?:[A-Za-z0-9_.~%-]{1,40}=[^&\s" '"' r"'<>#]{0,200}&){0,3}?"
        r"api_key=(?P<secret>"
        r"eyJ[A-Za-z0-9_-]{10,500}"  # JWT header (base64url)
        r"\.[A-Za-z0-9_-]{10,2000}"  # JWT payload (base64url)
        r"\.[A-Za-z0-9_-]{10,500})"  # JWT signature (base64url)
        r"(?![A-Za-z0-9_\-.])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # literal Accelerate host + JWT structure carry the precision
    context_keywords=[
        "prisma",
        "DATABASE_URL",
        "accelerate",
        "prisma-data.net",
        "PRISMA_ACCELERATE",
    ],
    known_test_values={
        # Single-character masks at the minimum segment widths. Built by
        # concatenation so no contiguous token-shaped literal sits in source.
        "eyJ" + fill * 10 + "." + fill * 10 + "." + fill * 10
        for fill in ("x", "X", "0")
    },
    recommendation=(
        "Delete this API key in the Prisma Console (project > Accelerate /"
        " Prisma Postgres > API keys), generate a replacement and update"
        " DATABASE_URL in every environment. Review database activity for the"
        " exposure window and keep connection strings in a secrets manager,"
        " never in committed .env files."
    ),
    tags=["database", "prisma", "postgres", "connection-string", "jwt"],
)


# ===================================================
# PUTTY PPK / COSIGN ENCRYPTED KEYS (2026-11-16)
# ===================================================

def _ppk_placeholders() -> set[str]:
    """PuTTY key-file blocks whose key data is an obvious placeholder.

    confidence_base 0.95 sits above the 0.85 FP-wordlist gate, so docs-style
    masks must be pinned explicitly to score as test values.
    """
    values: set[str] = set()
    for version, mac in (("2", "0" * 40), ("3", "0" * 64)):
        for fill in ("A", "x"):
            values.add(
                f"PuTTY-User-Key-File-{version}: ssh-ed25519\n"
                "Encryption: none\n"
                "Comment: example\n"
                "Public-Lines: 1\n"
                f"{fill * 64}\n"
                "Private-Lines: 1\n"
                f"{fill * 64}\n"
                f"Private-MAC: {mac}"
            )
    return values


PUTTY_PPK_PRIVATE_KEY = SecretPattern(
    id="putty_ppk_private_key",
    name="PuTTY PPK Private Key File",
    description=(
        "PuTTY private key file (.ppk), format versions 1-3 — the"
        " 'PuTTY-User-Key-File-<n>: <algorithm>' header, the 'Encryption:'"
        " line, the public and private key-data sections and the closing"
        " 'Private-MAC:' (or v1 'Private-Hash:') line. With 'Encryption: none'"
        " the private key is in clear; 'aes256-cbc' files are passphrase"
        " protected (still worth rotating: the passphrase is often stored"
        " nearby). Used by PuTTY, WinSCP and FileZilla for SSH access."
    ),
    provider="putty",
    severity="critical",
    # Header / Encryption / Public-Lines / (v3 Key-Derivation + Argon2-*) /
    # Private-Lines / Private-MAC layout per PuTTY's own documentation,
    # Appendix C "PPK file format". The span runs from the header to the end
    # of the MAC so redaction covers the private key lines.
    # Source: https://the.earth.li/~sgtatham/putty/latest/htmldoc/AppendixC.html
    regex=re.compile(
        r"(?P<secret>PuTTY-User-Key-File-[123]:[ \t]*[A-Za-z0-9@.-]{3,64}\r?\n"
        r"Encryption:[ \t]*[A-Za-z0-9-]{1,32}\r?\n"
        r"(?:[^\r\n]{0,256}\r?\n){1,80}?"
        r"Private-Lines:[ \t]*\d{1,4}\r?\n"
        r"(?:[A-Za-z0-9+/=]{1,128}\r?\n){1,128}"
        r"Private-(?:MAC|Hash):[ \t]*[0-9a-fA-F]{40,64})"
        r"(?![0-9a-fA-F])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # structural multi-line block; the header is the anchor
    context_keywords=["putty", "ppk", "puttygen", "winscp", "ssh", "private key"],
    known_test_values=_ppk_placeholders(),
    recommendation=(
        "Remove the matching public key from ~/.ssh/authorized_keys (and any"
        " cloud or Git host it was registered with) on every server that"
        " accepted it, then generate a new key pair with puttygen and protect"
        " it with a passphrase."
    ),
    tags=["infrastructure", "ssh", "putty", "key"],
)


def _cosign_placeholders() -> set[str]:
    """Cosign PEM blocks whose body is an obvious placeholder."""
    values: set[str] = set()
    for label in ("ENCRYPTED COSIGN PRIVATE KEY", "ENCRYPTED SIGSTORE PRIVATE KEY"):
        for body in ("REDACTED" * 6, "x" * 64, "...\n" * 12 + "..."):
            values.add(f"-----BEGIN {label}-----\n{body}\n-----END {label}-----")
    return values


COSIGN_ENCRYPTED_PRIVATE_KEY = SecretPattern(
    id="cosign_encrypted_private_key",
    name="Cosign / Sigstore Encrypted Private Key",
    description=(
        "Sigstore cosign signing key as written by 'cosign generate-key-pair'"
        " (cosign.key) — a PEM block labelled 'ENCRYPTED SIGSTORE PRIVATE KEY'"
        " (or the older 'ENCRYPTED COSIGN PRIVATE KEY') wrapping an"
        " scrypt + secretbox envelope. It is password-encrypted, but"
        " COSIGN_PASSWORD frequently leaks in the same CI configuration, and"
        " together they let an attacker sign container images and artifacts"
        " that verify as yours."
    ),
    provider="sigstore",
    severity="high",
    # PEM types CosignPrivateKeyPemType / SigstorePrivateKeyPemType in
    # pkg/cosign/keys.go. ssh_private_key does not match these labels (it
    # needs 'PRIVATE KEY' right after the optional 'ENCRYPTED '), so the two
    # are disjoint; the backreference pins BEGIN and END to the same label.
    # Source: https://github.com/sigstore/cosign/blob/main/pkg/cosign/keys.go
    regex=re.compile(
        r"(?P<secret>-----BEGIN ENCRYPTED (?P<label>COSIGN|SIGSTORE) PRIVATE KEY-----"
        r"[\s\S]{40,8000}?"
        r"-----END ENCRYPTED (?P=label) PRIVATE KEY-----)",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # structural PEM armor
    context_keywords=["cosign", "sigstore", "COSIGN_PASSWORD", "cosign.key", "sign"],
    known_test_values=_cosign_placeholders(),
    recommendation=(
        "Generate a new key pair with 'cosign generate-key-pair', publish the"
        " new public key to every verifier and policy (Kyverno, Connaisseur,"
        " admission controllers), and rotate COSIGN_PASSWORD. Re-sign"
        " artifacts you still ship and treat signatures made with the old key"
        " after the leak as untrusted. Consider keyless signing instead."
    ),
    tags=["infrastructure", "sigstore", "cosign", "supply-chain", "key"],
)


# ===================================================
# INFLUXDB 3 API TOKEN (2026-12-27)
# ===================================================
# An InfluxDB 3 server issues these for its operator token, named admin tokens
# and resource tokens. Clients read INFLUXDB3_AUTH_TOKEN or send the token as
# 'Authorization: Bearer ...'.
#
# THE FORMAT IS THE VENDOR'S, END TO END: create_token_and_hash() appends
# URL_SAFE_NO_PAD base64 of 64 OsRng bytes to 'apiv3_'. 512 bits is always 86
# characters, and the last one carries only two significant bits, so it is
# always A, Q, g or w. '-' and '_' are body characters, so explicit
# lookarounds are used instead of \b.
# InfluxDB v2 tokens have no prefix and are not matched.

INFLUXDB3_API_TOKEN = SecretPattern(
    id="influxdb3_api_token",
    name="InfluxDB 3 API Token",
    description=(
        "InfluxDB 3 API token — the literal 'apiv3_' prefix followed by 86"
        " base64url characters encoding 64 random bytes. Authenticates to the"
        " InfluxDB 3 HTTP API and CLI; an admin token grants full control of the"
        " server, including its databases and other tokens."
    ),
    provider="influxdata",
    severity="high",
    # Source: https://github.com/influxdata/influxdb/blob/185688a5a813016c0d26ec10abbad2ca770670ed/influxdb3_catalog/src/catalog.rs#L319-L328
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>apiv3_[A-Za-z0-9_-]{85}[AQgw])"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # vendor prefix, exact width and constrained last character
    context_keywords=[
        "influx",
        "influxdb3",
        "INFLUXDB3_AUTH_TOKEN",
        "Bearer",
        "token",
    ],
    known_test_values={
        # Single-character masks closed with each legal final character.
        "api" + "v3_" + fill * 85 + last
        for fill in ("0", "a", "A", "x", "X")
        for last in ("A", "Q", "g", "w")
    },
    recommendation=(
        "Revoke the token: run 'influxdb3 create token --admin --regenerate' for"
        " the operator token, or delete a named token with 'influxdb3 delete"
        " token' and create a replacement. Then update INFLUXDB3_AUTH_TOKEN and"
        " every client that used it, and review the server for unexpected"
        " queries, writes, databases or tokens."
    ),
    tags=["database", "influxdb", "time-series", "api-token"],
)


register(
    POSTGRES_CONNECTION_STRING,
    MYSQL_CONNECTION_STRING,
    MONGODB_CONNECTION_STRING,
    REDIS_CONNECTION_STRING,
    PASSWORD_IN_URL,
    ENV_DATABASE_PASSWORD,
    SSH_PRIVATE_KEY,
    # Batch 8 — vendor-sourced patterns (2026-06-22)
    PGP_PRIVATE_KEY,
    SUPABASE_SERVICE_KEY,
    RABBITMQ_CONNECTION_STRING,
    JDBC_CONNECTION_STRING,
    COUCHBASE_CONNECTION_STRING,
    # Batch 10 — vendor-sourced patterns (2026-07-06)
    NEON_API_KEY,
    # Batch 12 — vendor-sourced patterns (2026-07-13)
    ASTRA_DB_APPLICATION_TOKEN,
    # 2026-07-21 — Xata API key (prefix-anchored, vendor Go source)
    XATA_API_KEY,
    # 2026-07-28 — Supabase secret API key (new-format sb_secret_ opaque key)
    SUPABASE_SECRET_KEY,
    # 2026-07-29 — CockroachDB Cloud service-account API key (CCDB1_ prefix)
    COCKROACHDB_CLOUD_API_KEY,
    # 2026-08-05 — MongoDB Atlas service-account client secret (mdb_sa_sk_ prefix)
    MONGODB_ATLAS_SERVICE_ACCOUNT_CLIENT_SECRET,
    # 2026-08-31 — Supabase personal access token (management plane;
    # vendor CLI validator: ^sbp_(oauth_)?[a-f0-9]{40}$)
    SUPABASE_PERSONAL_ACCESS_TOKEN,
    # 2026-09-07 — WireGuard private / pre-shared key, anchored on the
    # literal config field name because the 44-character base64 value
    # is far too generic alone. 'PublicKey' is deliberately excluded.
    WIREGUARD_PRIVATE_KEY,
    # 2026-10-19 — Prisma Accelerate API key (JWT in a
    # prisma[+postgres]://accelerate.prisma-data.net/?api_key= URL; template per
    # Prisma's own docs). Wins dedup over jwt_token.
    PRISMA_ACCELERATE_API_KEY,
    # 2026-10-23 — base64-encoded PEM private key (Kubernetes Secret data,
    # CI variables). Header prefixes re-derived from base64.b64encode.
    BASE64_ENCODED_PEM_PRIVATE_KEY,
    # 2026-11-16 — PuTTY .ppk private key file (structural v1-3 block per
    # PuTTY Appendix C) and cosign / Sigstore encrypted PEM private key.
    PUTTY_PPK_PRIVATE_KEY,
    COSIGN_ENCRYPTED_PRIVATE_KEY,
    # 2026-12-27 — InfluxDB 3 API token ('apiv3_' + 86 base64url = 64 random
    # bytes; per the vendor's own create_token_and_hash()).
    INFLUXDB3_API_TOKEN,
)
