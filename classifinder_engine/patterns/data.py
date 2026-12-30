"""
ClassiFinder — Data, Analytics, and Dev Tools Patterns (Batch 4 Part 2.3)

Patterns for data warehouses (ClickHouse Cloud, PlanetScale), product analytics
(PostHog), API tooling (Postman), search infrastructure (Algolia), and headless
CMSes (Contentful, Ghost).

Pattern design notes:
- All patterns use prefix anchors or context gating per Betterleaks observations.
- ClickHouse uses a fixed-byte prefix (4b1d) — not a vendor-published anchor but
  empirically observed across BL's corpus.
- PlanetScale ships 3 distinct token types with pscale_<type>_ prefixes; the
  vendor-published "ID dependency" rule (BL's planetscale-id) isn't ported —
  we accept slightly higher FP risk on the bare prefixes for simplicity.
- Body shapes from Betterleaks MIT cmd/generate/config/rules/*.go.
- All test fixtures use clearly-synthetic patterns to avoid triggering
  external secret scanners.
"""

import re

from .registry import SecretPattern, register

# ===================================================
# CLICKHOUSE CLOUD
# ===================================================

CLICKHOUSE_CLOUD_API_SECRET_KEY = SecretPattern(
    id="clickhouse_cloud_api_secret_key",
    name="ClickHouse Cloud API Secret Key",
    description=(
        "ClickHouse Cloud API secret key (4b1d prefix + 38 alphanumeric chars)."
        " Used to authenticate against ClickHouse Cloud's management API."
    ),
    provider="clickhouse",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/clickhouse.go) — 4b1d prefix.
    regex=re.compile(
        r"(?P<secret>4b1d[A-Za-z0-9]{38})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.93,
    entropy_threshold=3.0,
    context_keywords=["clickhouse", "CLICKHOUSE_CLOUD", "api_secret"],
    known_test_values=set(),
    recommendation=(
        "Revoke this ClickHouse Cloud API secret in the cloud console under"
        " Account > API Keys."
    ),
    tags=["data", "clickhouse", "data-warehouse"],
)


# ===================================================
# PLANETSCALE
# ===================================================

PLANETSCALE_API_TOKEN = SecretPattern(
    id="planetscale_api_token",
    name="PlanetScale API Token",
    description=(
        "PlanetScale API token with pscale_tkn_ prefix (32-64 alphanumeric/extended chars)."
        " Used to authenticate against PlanetScale DBaaS management APIs."
    ),
    provider="planetscale",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/planetscale.go) — pscale_tkn_ prefix
    regex=re.compile(
        r"(?P<secret>pscale_tkn_[\w=.\-]{32,64})"
        r"(?![\w=.\-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=3.0,
    context_keywords=["planetscale", "PSCALE_TOKEN", "pscale_tkn"],
    known_test_values=set(),
    recommendation=(
        "Revoke this PlanetScale API token at app.planetscale.com under"
        " Account Settings > API Tokens."
    ),
    tags=["data", "planetscale", "database"],
)


PLANETSCALE_OAUTH_TOKEN = SecretPattern(
    id="planetscale_oauth_token",
    name="PlanetScale OAuth Token",
    description=(
        "PlanetScale OAuth token with pscale_oauth_ prefix (32-64 chars)."
        " Used by OAuth-integrated PlanetScale applications."
    ),
    provider="planetscale",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/planetscale.go) — pscale_oauth_ prefix
    regex=re.compile(
        r"(?P<secret>pscale_oauth_[\w=.\-]{32,64})"
        r"(?![\w=.\-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=3.0,
    context_keywords=["planetscale", "pscale_oauth", "oauth"],
    known_test_values=set(),
    recommendation=(
        "Revoke this PlanetScale OAuth token via the OAuth application's"
        " management interface."
    ),
    tags=["data", "planetscale", "database", "oauth"],
)


PLANETSCALE_PASSWORD = SecretPattern(
    id="planetscale_password",
    name="PlanetScale Database Password",
    description=(
        "PlanetScale database password with pscale_pw_ prefix (32-64 chars)."
        " Used for direct database connections to PlanetScale-hosted branches."
    ),
    provider="planetscale",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/planetscale.go) — pscale_pw_ prefix
    regex=re.compile(
        r"(?P<secret>pscale_pw_[\w=.\-]{32,64})"
        r"(?![\w=.\-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=3.0,
    context_keywords=["planetscale", "pscale_pw", "password", "DATABASE_URL"],
    known_test_values=set(),
    recommendation=(
        "Rotate this PlanetScale database password at app.planetscale.com"
        " under the branch's Connect dialog."
    ),
    tags=["data", "planetscale", "database", "password"],
)


# ===================================================
# POSTHOG
# ===================================================

POSTHOG_PROJECT_API_KEY = SecretPattern(
    id="posthog_project_api_key",
    name="PostHog Project API Key",
    description=(
        "PostHog project-scoped API key with phc_ prefix and a 44-character base57 body."
        " Used by client SDKs to send events; not strictly secret but identifies the project."
    ),
    provider="posthog",
    severity="medium",
    # Body charset is PostHog's BASE57 = BASE62 minus the ambiguous characters
    # 0, 1, O, I and l, so a token can never contain those five. Length is
    # exactly 44: generate_random_token(32) forces the top bit of a 256-bit
    # integer and base-57 encodes it without zero padding, and
    # 57**43 == 2**250.8 < 2**255 <= value < 2**256 < 2**256.6 == 57**44.
    # Corrected 2026-08-08: the previous [A-Za-z0-9]{43} bound came from a
    # third-party detector catalog rather than the generator, and with the
    # right-hand boundary it matched only ~2% of real keys.
    # Source: https://github.com/PostHog/posthog/blob/master/posthog/models/utils.py
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>phc_[23456789abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ]{44})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.93,
    entropy_threshold=3.0,
    context_keywords=["posthog", "POSTHOG_PROJECT_API_KEY", "phc_"],
    known_test_values=set(),
    recommendation=(
        "Project API keys are sent by client SDKs and are semi-public, but"
        " if found alongside personal API keys, both should be rotated in PostHog."
    ),
    tags=["data", "posthog", "analytics"],
)


POSTHOG_PERSONAL_API_KEY = SecretPattern(
    id="posthog_personal_api_key",
    name="PostHog Personal API Key",
    description=(
        "PostHog personal API key with phx_ prefix and a 48-49 character base57 body."
        " Used for administrative PostHog API operations — higher privilege."
    ),
    provider="posthog",
    severity="critical",
    # Body charset is PostHog's BASE57 = BASE62 minus the ambiguous characters
    # 0, 1, O, I and l. Length is 48 OR 49: the key is "phx_" +
    # generate_random_token(35), which forces the top bit of a 280-bit integer
    # and base-57 encodes it without zero padding. 57**48 == 2**279.98 < 2**280,
    # so about 3% of tokens carry a 49th character — the same arithmetic as the
    # phs_ token below. Corrected 2026-08-08: the previous [A-Za-z0-9]{47} bound
    # came from a third-party detector catalog rather than the generator, and
    # with the right-hand boundary it matched only ~2% of real keys.
    # Source: https://github.com/PostHog/posthog/blob/master/posthog/models/utils.py
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>phx_[23456789abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ]{48,49})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=3.0,
    context_keywords=["posthog", "POSTHOG_PERSONAL_API_KEY", "phx_"],
    known_test_values=set(),
    recommendation=(
        "Revoke this PostHog personal API key in user settings under"
        " Account Settings > Personal API Keys."
    ),
    tags=["data", "posthog", "analytics"],
)


POSTHOG_SECRET_API_TOKEN = SecretPattern(
    id="posthog_secret_api_token",
    name="PostHog Secret API Token",
    description=(
        "PostHog secret API token with phs_ prefix and a 48-49 character base57 body."
        " Authenticates feature-flag local evaluation, which returns every flag"
        " definition for the project including rollout percentages and cohort filters."
    ),
    provider="posthog",
    severity="high",
    # Body charset is PostHog's BASE57 = BASE62 minus the ambiguous characters
    # 0, 1, O, I and l, so a token can never contain those five. Length is 48 OR
    # 49: generate_random_token_secret() is "phs_" + generate_random_token(35),
    # which forces the top bit of a 280-bit integer and base-57 encodes it
    # without zero padding. 57**48 == 2**279.98 < 2**280, so about 3% of tokens
    # carry a 49th character; a fixed {48} bound would silently miss those.
    # Source: https://github.com/PostHog/posthog/blob/master/posthog/models/utils.py
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>phs_[23456789abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ]{48,49})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=4.0,
    context_keywords=[
        "posthog",
        "POSTHOG_SECRET_API_KEY",
        "local_evaluation",
        "feature_flag",
        "phs_",
    ],
    known_test_values=set(),
    recommendation=(
        "Rotate this PostHog secret API token under Project Settings > Feature"
        " flags > Secure API key, then update every service that calls"
        " /api/feature_flag/local_evaluation. Treat the flag definitions it"
        " exposed as disclosed — rollout conditions and cohort definitions"
        " commonly embed user-property filters."
    ),
    tags=["data", "posthog", "analytics", "feature-flags"],
)


# PostHog OAuth tokens (2026-09-29). PostHog's OAuth 2.0 provider (the flow
# behind its MCP server, CLI and third-party apps) mints access and refresh
# tokens with posthog.models.utils.generate_random_oauth_access_token /
# generate_random_oauth_refresh_token: OAUTH_ACCESS_TOKEN_PREFIX = "pha_" and
# OAUTH_REFRESH_TOKEN_PREFIX = "phr_", each + generate_random_token() — the
# same 32-byte generator as phc_ above. Access tokens live 1 hour; refresh
# tokens 30 days and rotate on use (posthog/settings/web.py OAUTH2_PROVIDER).
_POSTHOG_BASE57 = "[23456789abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ]"

POSTHOG_OAUTH_ACCESS_TOKEN = SecretPattern(
    id="posthog_oauth_access_token",
    name="PostHog OAuth Access Token",
    description=(
        "PostHog OAuth 2.0 access token with pha_ prefix and a 44-character base57 body."
        " A bearer credential for the PostHog API carrying whatever scopes the user"
        " granted the OAuth application, up to full access."
    ),
    provider="posthog",
    severity="high",
    # Body charset is PostHog's BASE57 = BASE62 minus the ambiguous characters
    # 0, 1, O, I and l. Length is exactly 44: generate_random_token(32) forces
    # the top bit of a 256-bit integer and base-57 encodes it without zero
    # padding, and 57**43 == 2**250.8 < 2**255 <= value < 2**256 < 57**44.
    # Tokens minted before the 2026-03-30 base57 switch were base62 without the
    # forced bit, but with a 1-hour access / 30-day refresh lifetime every one
    # of them has long expired, so only the current format is matched.
    # Source: https://github.com/PostHog/posthog/blob/master/posthog/models/utils.py
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>pha_" + _POSTHOG_BASE57 + r"{44})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=["posthog", "access_token", "oauth", "Bearer", "pha_"],
    known_test_values={"pha_" + "x" * 44, "pha_" + "X" * 44},
    recommendation=(
        "Revoke the OAuth application's access in PostHog, or call the OAuth"
        " token-revocation endpoint, so the paired refresh token is invalidated"
        " too. Access tokens expire after one hour, but assume the scopes it"
        " carried were exercised until then."
    ),
    tags=["data", "posthog", "analytics", "oauth"],
)


POSTHOG_OAUTH_REFRESH_TOKEN = SecretPattern(
    id="posthog_oauth_refresh_token",
    name="PostHog OAuth Refresh Token",
    description=(
        "PostHog OAuth 2.0 refresh token with phr_ prefix and a 44-character base57 body."
        " Exchanged at the token endpoint for new access tokens for up to 30 days."
    ),
    provider="posthog",
    severity="critical",
    # Same generator, charset and exact 44-character width as pha_ above; only
    # the prefix differs. Refresh tokens rotate on use and expire after 30 days
    # (REFRESH_TOKEN_EXPIRE_SECONDS), so only the current base57 form is live.
    # Source: https://github.com/PostHog/posthog/blob/master/posthog/models/utils.py
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>phr_" + _POSTHOG_BASE57 + r"{44})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=["posthog", "refresh_token", "oauth", "grant_type", "phr_"],
    known_test_values={"phr_" + "x" * 44, "phr_" + "X" * 44},
    recommendation=(
        "Revoke the OAuth application's access in PostHog, or call the OAuth"
        " token-revocation endpoint with this refresh token."
        " A refresh token can mint new access tokens until revoked or expired,"
        " so rotate it even if the paired access token has already expired."
    ),
    tags=["data", "posthog", "analytics", "oauth"],
)


# ===================================================
# POSTMAN
# ===================================================

POSTMAN_API_TOKEN = SecretPattern(
    id="postman_api_token",
    name="Postman API Token",
    description=(
        "Postman API token with PMAK- prefix (24-hex + - + 34-hex structure)."
        " Used to authenticate against Postman's collection and workspace APIs."
    ),
    provider="postman",
    severity="high",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/postman.go) — PMAK- prefix
    regex=re.compile(
        r"(?P<secret>PMAK-[a-f0-9]{24}-[a-f0-9]{34})"
        r"(?![a-f0-9])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=3.0,
    context_keywords=["postman", "POSTMAN_API_KEY", "PMAK"],
    known_test_values=set(),
    recommendation=(
        "Revoke this Postman API key in user settings under Account > API keys."
    ),
    tags=["data", "postman", "api-tooling"],
)

# ===================================================
# POSTMAN COLLECTION ACCESS KEY — 'PMAT-' (2026-10-13)
# ===================================================
# Postman collection access key: the literal 'PMAT-' prefix followed by exactly
# 26 Crockford base32 characters (a ULID: [0-9A-HJKMNP-TV-Z], no I/L/O/U), 31
# in total. Grants read-only access to one collection through the Postman API
# (e.g. Run-in-Postman / ?access_key= links). Unused keys expire after 60 days;
# each use extends the expiry by another 60 days.
# - PREFIX + WIDTH, VENDOR-DOCUMENTED: Postman's API reference "Get collection
#   access keys" shows the masked example tokens PMAT- + 22 '*' + 4 visible
#   characters (43BR, 51FZ), i.e. a 26-character body.
# - ALPHABET: the vendor page does not name it; Crockford base32 matches the
#   visible characters and ULID width, and every public value measured used it.
#   The measured sources are not named because they hold live keys.
# Disjoint from postman_api_token (PMAK- + hex). Guards, confidence and test
# values are ClassiFinder's own.
POSTMAN_COLLECTION_ACCESS_KEY = SecretPattern(
    id="postman_collection_access_key",
    name="Postman Collection Access Key",
    description=(
        "Postman collection access key — 'PMAT-' followed by 26 Crockford base32"
        " characters (ULID). Grants read-only access to a Postman collection via"
        " the Postman API."
    ),
    provider="postman",
    severity="medium",
    # Source: https://learning.postman.com/api-docs/api-reference/collection-access-keys/get-collection-access-keys
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>PMAT-[0-9A-HJKMNP-TV-Z]{26})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,  # prefix + fixed-width Crockford body carry the precision
    context_keywords=[
        "postman",
        "access_key",
        "collection",
        "api.getpostman.com",
    ],
    known_test_values={
        # Single-character masks — how docs and redacted configs render this
        # key. 0.90 sits above the 0.85 FP-wordlist gate, so they are pinned
        # here (~0.15). Built by concatenation: no contiguous key literal.
        "PM" + "AT-" + fill * 26
        for fill in ("X", "0", "A")
    },
    recommendation=(
        "Revoke this collection access key in Postman (Settings > API keys >"
        " Collection access keys, or DELETE /collection-access-keys/{keyId} via"
        " the Postman API), then generate a new one only if the collection must"
        " stay shareable. Review the collection for secrets in variables, auth"
        " helpers and example responses, since anyone holding the key can read it."
    ),
    tags=["data", "postman", "api-tooling"],
)


# ===================================================
# ALGOLIA
# ===================================================

ALGOLIA_API_KEY = SecretPattern(
    id="algolia_api_key",
    name="Algolia API Key",
    description=(
        "Algolia API key (32 hex chars, context-gated near algolia keyword)."
        " Used to authenticate against Algolia's search APIs."
    ),
    provider="algolia",
    severity="high",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/algolia.go) — context-gated 32-hex
    regex=re.compile(
        r"(?:"
        r"(?:ALGOLIA[_-]?(?:API[_-]?KEY|ADMIN[_-]?KEY|SEARCH[_-]?KEY|TOKEN)|algolia.*key|algolia.*token)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>[a-f0-9]{32})"
        r"(?![a-f0-9])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.85,
    entropy_threshold=3.0,
    context_keywords=["algolia", "search", "ALGOLIA_API_KEY"],
    known_test_values=set(),
    recommendation=(
        "Revoke this Algolia API key in the Algolia dashboard under API Keys."
        " Admin keys grant full index access — treat as critical if leaked."
    ),
    tags=["data", "algolia", "search"],
)


# ===================================================
# CONTENTFUL
# ===================================================

CONTENTFUL_DELIVERY_API_TOKEN = SecretPattern(
    id="contentful_delivery_api_token",
    name="Contentful Delivery API Token",
    description=(
        "Contentful delivery API token (43 alphanumeric chars, context-gated)."
        " Used to fetch published content from Contentful headless CMS."
    ),
    provider="contentful",
    severity="high",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/contentful.go) — context-gated 43-char
    regex=re.compile(
        r"(?:"
        r"(?:CONTENTFUL[_-]?(?:TOKEN|API[_-]?KEY|DELIVERY[_-]?TOKEN|ACCESS[_-]?TOKEN)|contentful.*token|contentful.*key)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>[A-Za-z0-9_\-]{43})"
        r"(?![A-Za-z0-9_\-])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.85,
    entropy_threshold=3.0,
    context_keywords=["contentful", "CONTENTFUL_TOKEN", "CONTENTFUL_DELIVERY_TOKEN"],
    known_test_values=set(),
    recommendation=(
        "Rotate this Contentful API token in the dashboard under"
        " Settings > API keys."
    ),
    tags=["data", "contentful", "cms"],
)


# ===================================================
# PINECONE
# ===================================================

PINECONE_API_KEY = SecretPattern(
    id="pinecone_api_key",
    name="Pinecone API Key",
    description=(
        "Pinecone API key with pcsk_ prefix. Grants access to Pinecone vector"
        " database indexes."
    ),
    provider="pinecone",
    severity="high",
    # Independently authored — pcsk_ vendor-published prefix per Pinecone CLI
    # command reference (https://docs.pinecone.io/reference/cli/command-reference).
    regex=re.compile(
        r"(?P<secret>pcsk_[A-Za-z0-9_-]{20,})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=["pinecone", "PINECONE_API_KEY", "pcsk"],
    known_test_values=set(),
    recommendation=(
        "Revoke this key in the Pinecone console under API Keys."
        " Generate a new key and update your configuration."
    ),
    tags=["data", "pinecone", "vector-db"],
)


# ===================================================
# TURBOPUFFER
# ===================================================

TURBOPUFFER_API_KEY = SecretPattern(
    id="turbopuffer_api_key",
    name="Turbopuffer API Key",
    description=(
        "Turbopuffer API key with tpuf_ prefix. Grants access to Turbopuffer"
        " serverless vector database."
    ),
    provider="turbopuffer",
    severity="high",
    # Independently authored — tpuf_ vendor-published prefix per Turbopuffer
    # authentication docs (https://turbopuffer.com/docs/auth).
    regex=re.compile(
        r"(?P<secret>tpuf_[A-Za-z0-9]{20,})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=["turbopuffer", "TURBOPUFFER_API_KEY", "tpuf"],
    known_test_values=set(),
    recommendation=(
        "Revoke this key in the Turbopuffer dashboard."
        " Generate a new key and update your configuration."
    ),
    tags=["data", "turbopuffer", "vector-db"],
)


# ===================================================
# CHROMA
# ===================================================

CHROMA_API_KEY = SecretPattern(
    id="chroma_api_key",
    name="Chroma Cloud API Key",
    description=(
        "Chroma Cloud API key with ck- prefix. Grants access to Chroma Cloud"
        " vector database collections."
    ),
    provider="chroma",
    severity="high",
    # Independently authored — ck- vendor-published prefix per Chroma CLI login
    # docs (https://docs.trychroma.com/docs/cli/login). Short prefix is boundary-
    # and entropy-gated to avoid matching words like "lock-"/"buck-".
    regex=re.compile(
        r"(?<![A-Za-z0-9])"
        r"(?P<secret>ck-[A-Za-z0-9]{32,})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=3.5,
    context_keywords=["chroma", "CHROMA_API_KEY", "trychroma"],
    known_test_values=set(),
    recommendation=(
        "Revoke this key in the Chroma Cloud dashboard under API Keys."
        " Generate a new key and update your configuration."
    ),
    tags=["data", "chroma", "vector-db"],
)


# ===================================================
# TYPEFORM (Batch 8 — 2026-06-22)
# ===================================================

TYPEFORM_PERSONAL_ACCESS_TOKEN = SecretPattern(
    id="typeform_personal_access_token",
    name="Typeform Personal Access Token",
    description=(
        "Typeform personal access token with the 'tfp_' prefix followed by the"
        " token body. Grants access to a Typeform account's forms and responses."
    ),
    provider="typeform",
    severity="high",
    # Source: https://www.typeform.com/developers/get-started/personal-access-token/
    regex=re.compile(
        r"(?P<secret>tfp_[A-Za-z0-9]{40,60})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,
    context_keywords=["typeform", "TYPEFORM_TOKEN", "personal_access_token", "tfp"],
    known_test_values={
        "tfp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEf",
    },
    recommendation=(
        "Revoke this token in Typeform under Settings > Personal tokens and"
        " generate a replacement."
    ),
    tags=["data", "typeform"],
)


# ===================================================
# CLOUDINARY (Batch 10 — 2026-07-06)
# ===================================================

CLOUDINARY_URL = SecretPattern(
    id="cloudinary_url",
    name="Cloudinary URL (with API secret)",
    description=(
        "Cloudinary connection URL — the CLOUDINARY_URL environment-variable"
        " format: cloudinary://<api_key>:<api_secret>@<cloud_name>. The api_key"
        " is a 15-digit numeric string, the api_secret is a ~27-char base64url"
        " token, and cloud_name is the account slug. Prefix-anchored on the"
        " 'cloudinary://' scheme; the api_secret (the captured value) grants full"
        " Admin + Upload API access to the media account (upload, delete, admin)."
    ),
    provider="cloudinary",
    severity="high",
    # Format per https://cloudinary.com/documentation/node_quickstart
    # (cloudinary://<api_key>:<api_secret>@<cloud_name>): api_key = 15 digits,
    # api_secret = base64url token, cloud_name = account slug. Only the
    # api_secret (between ':' and '@') is captured so redaction masks the secret
    # and not the whole URL. Regex independently authored from the vendor spec.
    # Format per https://cloudinary.com/documentation/node_quickstart
    regex=re.compile(
        r"cloudinary://[0-9]{15}:"
        r"(?P<secret>[A-Za-z0-9_-]{20,40})"
        r"@[a-zA-Z0-9][a-zA-Z0-9_-]{1,40}",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,
    context_keywords=["cloudinary", "CLOUDINARY_URL", "cloud_name", "api_secret"],
    known_test_values={
        # The captured secret is the api_secret only (between ':' and '@').
        # Synthetic; concatenated so no scannable secret literal exists in source.
        "A" * 27,
    },
    recommendation=(
        "Rotate the API secret in the Cloudinary console under Settings > Access"
        " Keys, then update the CLOUDINARY_URL in every environment that used it."
    ),
    tags=["data", "cloudinary", "media"],
)


# ===================================================
# FRAME.IO DEVELOPER TOKEN
# ===================================================
# Legacy v2 (api.frame.io) developer tokens carry the distinctive 'fio-u-'
# prefix. The prefix is the citable anchor: Frame.io's official Python SDK
# (Frameio/python-frameio-client) documents `fioctl --token fio-u-...`, and
# GitGuardian independently ships a prefixed "Frame IO Token" detector. Only the
# exact body length/charset are documented by other scanners, so this pattern is
# deliberately PREFIX-ANCHORED on the public 'fio-u-' spec with a generous body
# range rather than a hardcoded length. Frame.io v4 (Adobe Developer Console) has
# migrated to OAuth bearer tokens, but v2 fio-u- tokens are real and still exist.

FRAMEIO_DEVELOPER_TOKEN = SecretPattern(
    id="frameio_developer_token",
    name="Frame.io Developer Token",
    description=(
        "Frame.io legacy v2 developer token, anchored on the public 'fio-u-'"
        " prefix followed by a URL-safe token body. Grants API access to the"
        " Frame.io video-review account (assets, comments, projects). The prefix"
        " is documented by Frame.io's official Python SDK; v4 has since migrated"
        " to OAuth bearer tokens, but v2 fio-u- tokens remain valid where issued."
    ),
    provider="frameio",
    severity="high",
    # Source: https://github.com/Frameio/python-frameio-client
    # (official Frame.io Python SDK README documents the fio-u- developer-token
    # prefix: `fioctl --token fio-u-YOUR_TOKEN_HERE`). Prefix-anchored and
    # independently authored from the vendor-published prefix; body is a
    # bounded URL-safe charset, not a copied fixed length.
    regex=re.compile(
        r"(?P<secret>fio-u-[0-9A-Za-z_-]{20,100})(?![0-9A-Za-z_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=3.0,
    context_keywords=["frame.io", "frameio", "fio-u-", "FRAME_IO", "fioctl"],
    known_test_values={
        # Synthetic — clearly-fake all-'A' body, kept out of git as a real token
        # shape. Registered so the documented example down-scores to ~0.15.
        "fio-u-" + "A" * 64,
    },
    recommendation=(
        "Revoke this token in the Frame.io developer settings and issue a"
        " replacement; migrate to OAuth bearer tokens on Frame.io v4 where"
        " available."
    ),
    tags=["data", "frameio", "media"],
)


# ===================================================
# APIFY (Batch 12 — 2026-07-13; prefix-anchored)
# ===================================================

APIFY_API_TOKEN = SecretPattern(
    id="apify_api_token",
    name="Apify API Token",
    description=(
        "Apify (web-scraping / automation platform) API token — the literal"
        " 'apify_api_' prefix followed by a 36-character alphanumeric body. Used"
        " to authenticate against the Apify API and run/manage actors."
        " Prefix-anchored; grants full access to the account's actors, datasets,"
        " and storage."
    ),
    provider="apify",
    severity="high",
    # Source: https://docs.apify.com/platform/integrations/api
    # (Apify API docs — personal API tokens carry the 'apify_api_' prefix followed
    # by a fixed alphanumeric body). Independently authored — prefix anchor plus a
    # 36-char [A-Za-z0-9] body (no hyphen in the token body per the vendor spec).
    regex=re.compile(
        r"(?P<secret>apify_api_[A-Za-z0-9]{36})(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=3.0,
    context_keywords=["apify", "apify_api_", "APIFY_TOKEN", "APIFY_API_TOKEN"],
    known_test_values={
        # Synthetic — clearly-fake all-'A' body, concatenated to avoid a
        # real-looking literal. Down-scores to ~0.15.
        "apify_api_" + "A" * 36,
    },
    recommendation=(
        "Revoke this token in the Apify Console under Settings > Integrations >"
        " API tokens and rotate it in every integration that used it."
    ),
    tags=["data", "apify", "automation"],
)


# ===================================================
# APIFY PROXY (2026-11-03)
# ===================================================

APIFY_PROXY_PASSWORD = SecretPattern(
    id="apify_proxy_password",
    name="Apify Proxy Password",
    description=(
        "Apify Proxy password — the literal 'apify_proxy_' prefix followed by"
        " exactly 36 alphanumeric characters (48 in total). It is the password"
        " component of the proxy connection string"
        " http://<username>:<password>@proxy.apify.com:8000, where the username"
        " selects proxy groups and country and the password authenticates the"
        " whole account. The vendor documents that it is sent unencrypted in"
        " plain HTTP proxy authentication, and every request made through it is"
        " billed to the account's proxy usage. Distinct from the 'apify_api_'"
        " API token, which has its own pattern."
    ),
    provider="apify",
    severity="high",
    # Prefix and 36-char [A-Za-z0-9] body width taken from the full-width
    # "External connection" example in the vendor's own proxy usage guide.
    # Independently authored; no third-party detector consulted.
    # Source: https://docs.apify.com/platform/proxy/usage
    regex=re.compile(
        r"(?<![A-Za-z0-9_])(?P<secret>apify_proxy_[A-Za-z0-9]{36})(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # literal prefix plus exact body width carries the precision
    context_keywords=[
        "apify",
        "apify_proxy_",
        "APIFY_PROXY_PASSWORD",
        "proxy.apify.com",
        "proxy",
        "proxies",
    ],
    known_test_values={
        # Single-character masks, built by concatenation so no scannable
        # literal exists in source. Down-score to ~0.15.
        "apify_" + "proxy_" + fill * 36
        for fill in ("A", "0", "x")
    },
    recommendation=(
        "Reset the proxy password in the Apify Console under Proxy > Settings,"
        " update every scraper, SDK proxy configuration and environment file"
        " that used it, and review the account's proxy usage statistics for"
        " traffic you did not generate."
    ),
    tags=["data", "apify", "proxy", "scraping"],
)


# ===================================================
# DATABENTO (2026-07-27)
# ===================================================

DATABENTO_API_KEY = SecretPattern(
    id="databento_api_key",
    name="Databento API Key",
    description=(
        "Databento (databento.com) API key — the credential for a paid market"
        " data subscription. The format is the literal 'db-' prefix followed by"
        " exactly 29 alphanumeric characters, 32 characters in total. That"
        " length is not a convention but a hard invariant: Databento's own"
        " client libraries reject any key whose length is not 32, so a"
        " well-formed match is a real key shape. Because Databento bills per"
        " byte of data delivered, a leaked key is a direct financial liability"
        " on top of the data access it grants. Severity is high."
        " The 'db-' prefix is short, so the pattern pins the body length"
        " exactly and requires hard non-word boundaries on both sides rather"
        " than accepting an open-ended body."
    ),
    provider="databento",
    severity="high",
    # Independently authored from Databento's own Rust client, whose ApiKey
    # constructor rejects any key whose length is not 32 with the message
    # "expected to be 32-characters long", and which documents the 'db-'
    # prefix. That fixes the body at exactly 29 characters after the prefix.
    # No third-party detector was consulted.
    # Source: https://github.com/databento/databento-rs/blob/main/src/lib.rs
    regex=re.compile(
        r"(?<![0-9A-Za-z_-])(?P<secret>db-[0-9A-Za-z]{29})(?![0-9A-Za-z])",
        re.ASCII,
    ),
    confidence_base=0.85,  # short prefix, but the exact 32-char total is vendor-enforced
    entropy_threshold=3.5,  # short prefix means the body must actually look random
    context_keywords=[
        "databento",
        "DATABENTO_API_KEY",
        "db-",
        "market data",
        "Authorization",
    ],
    known_test_values={
        # Synthetic alphabet-sequence body, assembled by concatenation.
        # Down-scores to ~0.15.
        "db-" + "AbCdEfGhIj" + "KlMnOpQrSt" + "UvWxYz012",
    },
    recommendation=(
        "Delete this key in the Databento portal under Settings > API keys and"
        " create a replacement. Check the account's usage and billing pages for"
        " unexpected data downloads charged while the key was exposed."
    ),
    tags=["data", "databento", "market-data"],
)


# ===================================================
# CONTENTFUL — MANAGEMENT PERSONAL ACCESS TOKEN (2026-08-01)
# ===================================================
# A second, distinct Contentful credential. CONTENTFUL_DELIVERY_API_TOKEN above
# is a context-gated, read-only 43-character DELIVERY token with no prefix. This
# one is the Content Management API personal access token: prefix-anchored on
# the literal CFPAT-, and it authenticates writes — creating, updating,
# publishing and deleting entries, assets and content types across every space
# the issuing user can reach, and managing those spaces' own API keys. Hence
# severity critical, where the delivery token stays high.
#
# The prefix and the body charset come from Contentful's own redaction regex,
# which the vendor applies to its CLI debug output:
#
#   contentful/experience-design-system-sdk-public
#     packages/experience-design-system-cli/src/lib/debug-logger.ts
#       /CFPAT-[A-Za-z0-9_-]{20,}/
#
# That pins the prefix and the base64url charset but is far too loose to ship as
# a detector, so the body length is pinned separately. There are two real shapes:
#
#   * CURRENT — 43 characters of [A-Za-z0-9_-]. That is 32 random bytes in
#     unpadded base64url, exactly the shape Contentful already uses for its
#     delivery token. Confirmed empirically: every CFPAT- occurrence harvested
#     across 60 public repositories has a 43-character body (length histogram
#     43:15, 42:2, 20:1 — the short ones being truncated placeholders).
#   * LEGACY — 64 lowercase hex characters. Confirmed by a real token captured
#     in Contentful's own PHP SDK end-to-end HTTP recording,
#     tests/Recordings/e2e_personal_access_token_create_get_revoke.json, whose
#     payload timestamps are 2018-04-16. No 64-hex body occurs anywhere in the
#     public corpus outside that recording, so it is treated as the older format
#     and kept only so historical leaks still resolve.
#
# The alternation is ordered 43-then-64 and closed by a negative lookahead, so a
# 64-hex body can never be mis-reported as a 43-character match: the first
# alternative consumes 43 characters, the lookahead sees hex still to come and
# fails, and the engine backtracks into the 64-hex alternative. An off-by-one on
# either body therefore matches nothing at all rather than matching short.
#
# No entropy threshold — the six-character vendor prefix plus the two fixed body
# lengths carry the signal, and gating a lowercase-hex body (max 4.0 bits per
# character) on entropy would only add false negatives.
#
# Additive, not a duplicate of contentful_delivery_api_token. That pattern is
# gated on a CONTENTFUL…TOKEN context word followed by exactly 43 characters
# closed by (?![A-Za-z0-9_-]); a CFPAT- token puts six extra characters of the
# same class in front of its body, so that 43-character window can never close
# on its trailing boundary and the delivery pattern cannot fire on a management
# token. Asserted in test_contentful_management_pat_does_not_collide_with_
# delivery_token, with a companion recall guard for the delivery token itself.
#
# The 2018 recording holds a real (long-since-revoked) token and is deliberately
# NOT registered as a known_test_value; the registered placeholders are all-zero
# bodies, assembled by concatenation so no scannable token literal exists in
# this file (GitHub push protection scans the public engine repo).

CONTENTFUL_MANAGEMENT_PERSONAL_ACCESS_TOKEN = SecretPattern(
    id="contentful_management_personal_access_token",
    name="Contentful Management Personal Access Token",
    description=(
        "Contentful Content Management API personal access token — the literal"
        " CFPAT- prefix followed by either 43 base64url characters (current"
        " format) or 64 lowercase hex characters (legacy format). Unlike the"
        " read-only delivery token, this credential writes: it creates,"
        " updates, publishes and deletes content and content types, and manages"
        " API keys, across every space the issuing user can reach."
    ),
    provider="contentful",
    severity="critical",
    # Prefix and body charset per Contentful's own CLI debug-output redaction
    # regex /CFPAT-[A-Za-z0-9_-]{20,}/ in experience-design-system-sdk-public
    # (packages/experience-design-system-cli/src/lib/debug-logger.ts). The
    # 43-character current body is the vendor's 32-byte base64url token shape,
    # corroborated by every CFPAT- occurrence in the public corpus; the 64-hex
    # legacy body is a real token recorded in the vendor's own PHP SDK
    # end-to-end HTTP fixture. Independently authored from those vendor
    # sources; no third-party detector code was consulted or ported.
    # Source: https://github.com/contentful/contentful-management.php/blob/master/tests/Recordings/e2e_personal_access_token_create_get_revoke.json
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>CFPAT-(?:[A-Za-z0-9_-]{43}|[0-9a-f]{64}))"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,  # vendor-unique prefix + two generator-fixed lengths
    entropy_threshold=0.0,
    context_keywords=[
        "contentful",
        "CONTENTFUL_MANAGEMENT_TOKEN",
        "CONTENTFUL_MANAGEMENT_API_ACCESS_TOKEN",
        "management-token",
        "personal access token",
    ],
    known_test_values={
        # All-zero bodies in both shapes — the canonical placeholder form for
        # this token and definitionally not live credentials. Built by
        # concatenation so no scannable token literal exists in source.
        "CFPAT-" + "0" * 43,
        "CFPAT-" + "0" * 64,
    },
    recommendation=(
        "Revoke this personal access token in Contentful under Account"
        " Settings > CMA tokens, then issue a replacement and update it"
        " everywhere it is configured — CI, the contentful CLI, migration"
        " scripts, and local .env files. Because a CMA personal access token"
        " carries the full permissions of the user who created it, review the"
        " audit log for every space that user can reach for unexpected"
        " content, content-type or API-key changes while the token was exposed."
    ),
    tags=["data", "contentful", "cms"],
)


# ===================================================
# GHOST (2026-08-10)
# ===================================================
# Ghost's Admin API key is the colon-joined pair {id}:{secret}, and it is the
# only pattern in this module with NO literal prefix to anchor on. The anchor is
# structural instead — a fixed-width 24-hex + ':' + 64-hex run, 89 characters
# exactly — so it is priced in the PEM-block / connection-string family
# (confidence_base 0.90) rather than the 0.95 the prefix-anchored siblings above
# get, and it carries no entropy threshold: hex is low-Shannon by construction
# (a real key measures ~4.0 bits) and any penalty would suppress every genuine
# credential.
#
# The two fixed widths come from the vendor's own code, not from prose:
#   - The generator, TryGhost/framework packages/security/lib/secret.js, branches
#     on the key type — 'content' takes 13 bytes / 26 hex, everything else takes
#     32 bytes / 64 hex via crypto.randomBytes(bytes).toString('hex').
#     TryGhost/Ghost core/server/models/api-key.js calls
#     security.secret.create(this.get('type')), and 'admin' falls to that else
#     branch, so the admin secret is exactly 64 lowercase hex characters. The
#     26-hex CONTENT key is a different, lower-privilege credential and is
#     deliberately not matched.
#   - The 24-hex left half is a bson-objectid (Ghost's primary key), and the
#     vendor's SDK validates the whole thing with /[0-9a-f]{24}:[0-9a-f]{64}/,
#     erroring with "'key' must have the following format {A}:{B}, where A is 24
#     hex characters and B is 64 hex characters".
# token.js in the same package does key.split(':') and uses the halves as the
# JWT 'keyid' header and the HS256 signing key, which is why the leaked artifact
# is the single joined string rather than either half.
#
# Both boundary guards are load-bearing, and the left one carries ':' on purpose:
#   - Without ':' in the lookbehind, an Astra DB application token
#     (AstraCS:<24 alnum>:<64 hex>, database.py) whose client id happened to be
#     all lowercase hex would embed this exact shape and be double-reported.
#   - Hex characters in the same lookbehind are what defeat the colon-joined
#     hash pair, the realistic FP surface here: an 'md5:sha256' manifest line
#     offers a 32-hex left side, which cannot donate a 24-hex suffix once the
#     preceding character must be non-hex. 'sha1:sha256' fails the same way.
# A bare ObjectId, a bare sha256, and 23/25-hex or 63/65-hex near-misses all
# fall out for want of the other half or the exact width. Every case is pinned
# in tests.

GHOST_ADMIN_API_KEY = SecretPattern(
    id="ghost_admin_api_key",
    name="Ghost Admin API Key",
    description=(
        "Ghost Admin API key — a 24-character hexadecimal key id, a ':'"
        " separator, and a 64-character lowercase-hex secret, 89 characters in"
        " total. The two halves are split apart by Ghost's SDK and used as the"
        " JWT 'keyid' header and the HS256 signing key, so the joined string is"
        " the whole credential. Grants full Ghost Admin API access: creating and"
        " modifying posts and pages, reading member PII including email"
        " addresses, and managing users, integrations and themes. Distinct from"
        " the 26-hex read-only Content API key, which is not matched."
    ),
    provider="ghost",
    severity="critical",
    # Width of the admin secret per Ghost's own generator,
    # https://github.com/TryGhost/framework/blob/main/packages/security/lib/secret.js
    # ('content' => 13 bytes/26 hex, else => 32 bytes/64 hex), selected by
    # https://github.com/TryGhost/Ghost/blob/main/ghost/core/core/server/models/api-key.js
    # which calls security.secret.create(this.get('type')). Both widths and the
    # colon join are restated as a machine-readable spec by the vendor's own SDK
    # validator. Independently authored from those vendor sources — the
    # boundary guards, confidence and known_test_values are ClassiFinder's own.
    # Source: https://github.com/TryGhost/SDK/blob/main/packages/admin-api/lib/admin-api.js
    regex=re.compile(
        r"(?<![0-9A-Za-z:._-])"
        r"(?P<secret>[0-9a-f]{24}:[0-9a-f]{64})"
        r"(?![0-9A-Za-z])",
        re.ASCII,
    ),
    # Structural anchor, not a prefix anchor — same family as the PEM blocks and
    # connection strings, so 0.90 rather than the 0.95 used above.
    confidence_base=0.90,
    # Deliberately 0.0: a 64-hex body tops out near 4.0 bits, so any threshold
    # that a placeholder failed would also fail real keys.
    entropy_threshold=0.0,
    context_keywords=[
        "ghost",
        "GHOST_ADMIN_API_KEY",
        "admin api key",
        "ghost-admin-api",
        "@tryghost/admin-api",
    ],
    known_test_values={
        # All-zero halves — the canonical placeholder form, assembled by
        # concatenation so no contiguous key literal exists in this file.
        # Down-scores to ~0.15.
        "0" * 24 + ":" + "0" * 64,
    },
    recommendation=(
        "Delete this integration's key in Ghost under Settings > Integrations,"
        " create a replacement, and update it everywhere the Admin API is"
        " called — CI, deployment scripts, and any @tryghost/admin-api client."
        " Because the key grants full Admin API access, review the site for"
        " unexpected posts, pages, users, themes or integrations, and treat"
        " member email addresses as exposed while the key was public."
    ),
    tags=["data", "ghost", "cms"],
)


# ===================================================
# TABLEAU
# ===================================================

# The Tableau Personal Access Token secret is a prefixless FIXED-WIDTH COMPOSITE
# and is anchorable only because of that: 22 characters of [A-Za-z0-9+/], the
# '==' base64 padding, a ':' joint, then exactly 32 mixed-case alphanumerics --
# 57 characters in total. The head is standard base64 that decodes to exactly
# 16 bytes (a 128-bit id), which is what makes the '==' padding structurally
# guaranteed rather than incidental, and the '==:' joint the safe anchor.
#
# Ten independent samples were measured before shipping -- Tableau's own
# published example plus nine unrelated real-world occurrences -- and all ten
# measured identically 22 + '==' + ':' + 32. Both widths are pinned in tests.
#
# The whole composite is the secret. Tableau's REST API reference shows it as
# the single `personalAccessTokenSecret` attribute value, so a pattern that
# reported only the 32-character tail would under-report the credential.
#
# Boundary guards are load-bearing and deliberately ASYMMETRIC:
#   - Left `(?<![A-Za-z0-9+/])` stops the head from being the last 22 characters
#     of a longer base64 body. It does NOT carry '=': `TABLEAU_PAT_SECRET=<v>`
#     is a primary carrier for this credential, and excluding '=' on the left
#     would blind the pattern to every env assignment.
#   - Right `(?![A-Za-z0-9=])` stops the tail from being the leading run of a
#     longer token, and carries '=' so a longer base64 body that merely
#     contains this shape cannot be reported.
#
# The mixed-case requirement on the tail is the false-positive defence. Its
# surface is checksum/manifest lines: base64 of 16 bytes IS the wire form of an
# MD5 digest, and a 32-character hex digest also satisfies [A-Za-z0-9]{32}, so
# '<base64 md5>==:<hex md5>' would otherwise match. Hex is single-case and
# always fails the two lookaheads; a genuine 32-character mixed-case tail fails
# them with probability ~3e-8. Measured, not assumed: the loose shape produced
# zero corpus hits, so this is preventive rather than reactive.

TABLEAU_PERSONAL_ACCESS_TOKEN_SECRET = SecretPattern(
    id="tableau_personal_access_token_secret",
    name="Tableau Personal Access Token Secret",
    description=(
        "Tableau Personal Access Token secret — 22 base64 characters, '==', a"
        " ':' joint, and 32 mixed-case alphanumerics, 57 characters in total"
        " with no prefix. Presented to the Tableau REST API sign-in endpoint as"
        " the `personalAccessTokenSecret` attribute alongside the token name,"
        " and grants full REST API access as the token's owner: querying and"
        " publishing workbooks and data sources, and — for a site or server"
        " administrator's token — site administration."
    ),
    provider="tableau",
    severity="high",
    # Composite widths and the '==:' joint per Tableau's own REST API
    # authentication reference, which publishes a concrete
    # personalAccessTokenSecret value of exactly this shape; corroborated by
    # nine further independent real-world occurrences, all measuring 22 + '=='
    # + ':' + 32. The boundary guards, the mixed-case tail requirement, the
    # confidence and the known_test_values are ClassiFinder's own.
    # Source: https://help.tableau.com/current/api/rest_api/en-us/REST/rest_api_ref_authentication.htm
    regex=re.compile(
        r"(?<![A-Za-z0-9+/])"
        r"(?P<secret>[A-Za-z0-9+/]{22}==:"
        r"(?=[A-Za-z0-9]{0,31}[a-z])"
        r"(?=[A-Za-z0-9]{0,31}[A-Z])"
        r"[A-Za-z0-9]{32})"
        r"(?![A-Za-z0-9=])",
        re.ASCII,
    ),
    # Structural anchor, not a prefix anchor — same family as the PEM blocks,
    # connection strings and the Ghost admin key above, so 0.90. It is also a
    # floor rather than a preference: below 0.85 the FP-wordlist penalty (-0.40)
    # would sink real secrets that merely sit in a *test* / *demo* / *staging*
    # context, and Tableau PATs are routinely issued per-environment.
    confidence_base=0.90,
    # Deliberately 0.0: every character of both halves is fixed-width and
    # random, so any entropy floor a placeholder failed would also fail real
    # secrets. The mixed-case tail requirement does the placeholder filtering.
    entropy_threshold=0.0,
    context_keywords=[
        "tableau",
        "personalAccessTokenSecret",
        "personal_access_token",
        "tableau_auth",
        "pat_secret",
        "tsRequest",
    ],
    known_test_values={
        # The literal Tableau prints in its own REST API authentication
        # reference — the single most-copied value of this shape. Assembled by
        # concatenation so no contiguous full-shape literal exists in this
        # repository. Down-scores to ~0.15.
        "vFel4qtGTZ2+Po0ZWT7YWg" + "==:" + "nMmSHnQ5kJBP17ZtsBgPtuVWdYJFAbBG",
    },
    recommendation=(
        "Revoke this personal access token in Tableau under My Account Settings"
        " > Personal Access Tokens (or, for another user's token, in Server/"
        "Cloud site settings), and issue a replacement. Update it everywhere the"
        " REST API is signed into — CI jobs, tabcmd/Tableau CLI wrappers, and"
        " any tableauserverclient script. Because the token authenticates as its"
        " owner, review the site's sign-in and job history for activity you did"
        " not initiate while the secret was exposed."
    ),
    tags=["data", "tableau", "analytics", "business-intelligence"],
)

# ===================================================
# DUB
# ===================================================

DUB_API_KEY = SecretPattern(
    id="dub_api_key",
    name="Dub API Key",
    description=(
        "Dub (dub.co) workspace API key — the literal 'dub_' prefix followed by a"
        " 24-character alphanumeric nanoid body, 28 characters in total. Authenticates"
        " the Dub REST API with workspace-scoped read/write on links, domains, tags,"
        " webhooks and analytics. Distinct from Dub's public identifiers (dub_pk_"
        " publishable key, dub_app_ OAuth client id) and from its other credentials"
        " (dub_app_secret_, dub_access_token_, dub_embed_), all of which carry an"
        " underscore inside the first 24 body characters and so cannot match."
    ),
    provider="dub",
    severity="high",
    # Prefix and body width come from the vendor's own generator rather than from
    # samples: apps/web/app/api/tokens/route.ts mints the key as
    # `dub_${nanoid(24)}`, and apps/web/lib/auth/workspace.ts gates restricted
    # tokens on `apiKey?.startsWith("dub_")`. The charset is exact too — the
    # nanoid imported there is packages/utils/src/functions/nanoid.ts, a
    # customAlphabet call over 62 alphanumerics, so stock nanoid's '_' and '-'
    # are NOT in the alphabet. Prefix + exact 24-character body is the anchor.
    # Source: https://github.com/dubinc/dub/blob/main/apps/web/app/api/tokens/route.ts
    regex=re.compile(
        r"(?<![0-9A-Za-z_])"
        r"(?P<secret>dub_[0-9A-Za-z]{24})"
        r"(?![0-9A-Za-z])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # prefix + exact nanoid(24) width are the anchor
    context_keywords=[
        "dub",
        "dub.co",
        "DUB_API_KEY",
        "api.dub.co",
        "workspace",
    ],
    known_test_values={
        # Single-character masks — how documentation and redacted logs render
        # this key. confidence_base sits above the 0.85 FP-wordlist gate, so
        # these must be pinned here to land at ~0.15 rather than as live keys.
        "dub_" + "x" * 24,
        "dub_" + "X" * 24,
        "dub_" + "0" * 24,
    },
    recommendation=(
        "Delete this key under Dub's workspace Settings > API Keys and issue a"
        " replacement, then update DUB_API_KEY everywhere it is configured — CI,"
        " deploy targets, and local .env files. Because the key is"
        " workspace-scoped, review the workspace's links, domains and webhook"
        " endpoints for changes made while it was exposed; a holder can rewrite"
        " destination URLs on existing short links and read all click analytics."
    ),
    tags=["data", "dub", "link-management", "analytics"],
)


# ===================================================
# OUTLINE
# ===================================================

OUTLINE_API_KEY = SecretPattern(
    id="outline_api_key",
    name="Outline API Key",
    description=(
        "Outline (getoutline.com / outline/outline) personal API key — the literal"
        " 'ol_api_' prefix followed by exactly 38 alphanumeric characters, 45"
        " characters in total. Sent as 'Authorization: Bearer' and carries the full"
        " scope of the user who created it: read, create, update and delete every"
        " document and collection that user can reach, plus admin operations if the"
        " user is an admin. Legacy Outline keys predate the prefix and are bare"
        " 38-character strings; those are deliberately NOT matched (see below)."
    ),
    provider="outline",
    severity="high",
    # Prefix, body width and charset all come from Outline's own generator and
    # validator rather than from observed samples:
    #   server/models/ApiKey.ts declares `static prefix = "ol_api_";` and the
    #   @BeforeValidate hook mints the credential as
    #   `const secret = `${ApiKey.prefix}${randomString(38)}`;`
    #   The same file's `match()` pins the width exactly:
    #   `text.replace(ApiKey.prefix, "").match(/^[\w]{38}$/)`.
    # The charset is base62, not `\w`: shared/random.ts gives randomString a
    # NUMBER argument, which defaults charset to "alphanumeric" and
    # capitalization to "mixed" — lowercase + uppercase + numeric, with no '_'
    # and no '-'. The `[\w]` in match() is a looser input-sniffing superset,
    # not the alphabet the generator draws from.
    #
    # Anchored ONLY on the prefix, deliberately. match()'s own comment reads
    # "cannot guarantee prefix here as older keys do not include it" — legacy
    # Outline keys are bare 38-character alphanumeric strings. Registering an
    # unprefixed variant would fire on every 38-character base62 run in every
    # document, so the legacy form is knowingly left undetected rather than
    # traded for an FP factory.
    #
    # No entropy gate: the body is a fixed-width random base62 run, so any
    # floor a placeholder failed would also sink real keys.
    # Source: https://github.com/outline/outline/blob/main/server/models/ApiKey.ts
    regex=re.compile(
        r"(?<![0-9A-Za-z_])"
        r"(?P<secret>ol_api_[0-9A-Za-z]{38})"
        r"(?![0-9A-Za-z])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # prefix + vendor-pinned 38-char width are the anchor
    context_keywords=[
        "outline",
        "getoutline",
        "OUTLINE_API_KEY",
        "app.getoutline.com",
        "wiki",
    ],
    known_test_values={
        # Single-character masks — how documentation and redacted logs render
        # this key. confidence_base sits above the 0.85 FP-wordlist gate, so
        # these must be pinned here to land at ~0.15 rather than as live keys.
        "ol_api_" + "x" * 38,
        "ol_api_" + "X" * 38,
        "ol_api_" + "0" * 38,
    },
    recommendation=(
        "Revoke this key under Outline's Settings > API Keys (or DELETE"
        " /api/apiKeys.delete) and issue a replacement, then update"
        " OUTLINE_API_KEY everywhere it is configured — CI, integrations, and"
        " local .env files. Because the key inherits the creating user's full"
        " scope, audit the workspace's document revision history and any"
        " newly-created shares for activity while it was exposed; every"
        " document and collection that user could read was readable with it."
    ),
    tags=["data", "outline", "wiki", "knowledge-base", "documentation"],
)


# ===================================================
# METABASE
# ===================================================

METABASE_API_KEY = SecretPattern(
    id="metabase_api_key",
    name="Metabase API Key",
    description=(
        "Metabase API key — the literal 'mb_' prefix followed by a 44-character"
        " standard-base64 body (43 data characters plus exactly one '=' pad),"
        " 47 characters in total. Sent as the 'x-api-key' request header and"
        " authenticated as the group-scoped user the key was minted for: every"
        " saved question, dashboard and collection that user can reach, and"
        " through them the results of queries against every database the"
        " Metabase instance is configured against."
    ),
    provider="metabase",
    severity="high",
    # Prefix, body width and charset all come from Metabase's own generator
    # rather than from observed samples:
    #   src/metabase/api_keys/models/api_key.clj
    #     (mu/defn generate-key ... "Generates a new API key - a random base64
    #      string prefixed with `mb_`"
    #      (u.secret/secret
    #        (str "mb_" (u.random/secure-base64
    #                     api-keys.schema/generated-bytes-key-length))))
    #   src/metabase/api_keys/schema.clj
    #     generated-bytes-key-length = 32
    #     prefix-length              = 7   ("the length of `mb_1234`")
    #     generated-string-key-length = 47, derived independently by the vendor
    #       (256 bits / 6 -> 42.67 unpadded chars -> ceil(/4) = 11 blocks
    #        -> 44 chars, + 3 for the prefix)
    #   src/metabase/util/random.cljc
    #     (defn secure-base64 [size]
    #       (Base64/encodeBase64String (secure-random-bytes size)))
    #
    # The body width is therefore DETERMINISTIC, not a measured range: 32 bytes
    # is 3*10 + 2, so the encoding is always 43 data characters followed by
    # exactly one '=' pad — 44 characters, matching the vendor's own
    # independently-computed 47-character total. The alphabet is STANDARD
    # base64 ([A-Za-z0-9+/] with '=' padding), not base64url, because Apache
    # Commons Codec's encodeBase64String is the standard encoder and has been
    # unchunked since Codec 1.5 (and 44 characters is under the 76-character
    # chunk threshold either way), so the body is always contiguous.
    #
    # Scope: only the GENERATED shape is matched. The same schema also admits
    # USER-SUPPLIED keys — `key.raw` is [:string {:min 12, :max 254}] with a
    # "must start with 'mb_'" predicate, used by enterprise config files — and
    # matching that would mean reporting any 12-character string beginning
    # 'mb_' as a credential. That is knowingly traded away for precision.
    #
    # 'mb_' is a weak three-character anchor on its own, so the precision is
    # carried by the exact 44-character padded body plus two independently
    # authored boundary guards. The left guard also excludes '-' because
    # base64url — the one alphabet in which the literal 'mb_' can appear
    # INSIDE a random-looking run — uses '-' and '_' as its extra two
    # characters; without it a base64url blob ending in a 'mb_'-prefixed tail
    # could be claimed. The right guard carries the body charset AND '=', so a
    # 43-character run that is really the head of a longer base64 payload is
    # never reported as a whole key ('mb_' + 43 chars + '==' is not a
    # canonical encoding of 32 bytes and is correctly rejected).
    #
    # No entropy gate: the body is a fixed-width random base64 run, so any
    # floor a placeholder failed would also sink real keys.
    # Source: https://github.com/metabase/metabase/blob/master/src/metabase/api_keys/models/api_key.clj
    regex=re.compile(
        r"(?<![0-9A-Za-z_-])"
        r"(?P<secret>mb_[0-9A-Za-z+/]{43}=)"
        r"(?![0-9A-Za-z+/=])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,  # fixed-width random base64 body; a floor could only sink real keys
    context_keywords=[
        "metabase",
        "METABASE_API_KEY",
        "MB_API_KEY",
        "x-api-key",
        "api/card",
    ],
    known_test_values={
        # Single-character masks — how documentation and redacted logs render
        # this key. confidence_base sits above the 0.85 FP-wordlist gate, so
        # these must be pinned here to land at ~0.15 rather than as live keys.
        "mb_" + "x" * 43 + "=",
        "mb_" + "X" * 43 + "=",
        "mb_" + "0" * 43 + "=",
    },
    recommendation=(
        "Delete this key in Metabase under Admin settings > Authentication >"
        " API keys (or DELETE /api/api-key/:id) and issue a replacement, then"
        " update METABASE_API_KEY everywhere it is configured — CI, embedding"
        " backends, and local .env files. The key authenticates as its"
        " associated group, so audit the instance's view and query logs"
        " (Admin settings > Tools > Question audit / the query_execution"
        " table) for activity while it was exposed: anything that group could"
        " query, including the underlying warehouses Metabase connects to,"
        " was readable with it."
    ),
    tags=["data", "metabase", "analytics", "business-intelligence", "dashboards"],
)


# ===================================================
# BUILDER.IO PRIVATE API KEY (2026-09-14)
# ===================================================

# Builder.io is a headless CMS / visual editor. Its PRIVATE API key is, in the
# vendor's words, "a server-side credential that grants write access to your
# Builder Content Space" — unlike the space's public API key, which is
# designed to ship in browser bundles and is deliberately NOT matched here.
#
# THE PREFIX IS THE VENDOR'S: Builder's own admin-sdk README tells the reader
# to "get a private key of the space you want to administer `bpk-xxx`", and
# Builder's own agent-native server code recognises a private key by the
# 'bpk-' prefix. The body — exactly 32 lowercase hex characters — is the
# verified shape of real keys; the vendor does not print one.
#
# HAZARD: 'bpk-' IS ALSO SKYSCANNER BACKPACK'S CSS CLASS PREFIX
# ('bpk-button--large', 'bpk-card__header', 'bpk-link'). The pinned 32-hex
# body plus guards that refuse [A-Za-z0-9_-] on both sides are what keep
# Backpack markup out; tests pin a set of Backpack class names. Do not loosen
# the body to a range or to [a-z0-9].

BUILDER_IO_PRIVATE_API_KEY = SecretPattern(
    id="builder_io_private_api_key",
    name="Builder.io Private API Key",
    description=(
        "Builder.io private API key — the literal 'bpk-' prefix followed by"
        " exactly 32 lowercase hex characters. A server-side credential with"
        " write access to the Builder Content Space it belongs to."
    ),
    provider="builder_io",
    severity="high",
    # 'bpk-' private-key prefix from the vendor's own admin-sdk README;
    # "server-side credential that grants write access" from
    # https://www.builder.io/c/docs/using-your-api-key
    # Source: https://github.com/BuilderIO/builder/blob/main/packages/admin-sdk/README.md
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>bpk-[a-f0-9]{32})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # fixed-width hex is capped at 4.0 bits; the prefix carries precision
    context_keywords=[
        "builder",
        "builder.io",
        "BUILDER_PRIVATE_KEY",
        "BUILDER_API_KEY",
        "createAdminApiClient",
        "bpk-",
    ],
    known_test_values={
        # All-zero / all-f / all-a fills are how a redacted key gets written.
        # confidence_base 0.95 sits above the 0.85 FP-wordlist gate, so they
        # are pinned here and land at ~0.15.
        "bp" + "k-" + "0" * 32,
        "bp" + "k-" + "f" * 32,
        "bp" + "k-" + "a" * 32,
    },
    recommendation=(
        "Revoke this private key in Builder.io (Account > Space settings >"
        " Private Keys) and create a replacement, then update the server-side"
        " configuration that uses it. Never ship a private key to a browser —"
        " client code should use the space's public API key. Review the"
        " space's content history for unexpected edits or publishes during the"
        " exposure window: a private key can write every model in the space."
    ),
    tags=["data", "builder_io", "cms", "headless-cms"],
)

# ===================================================
# DBT PLATFORM PERSONAL ACCESS TOKEN — 'dbtu_' (2026-10-19)
# ===================================================
# dbt platform (dbt Cloud) personal access token (PAT): the literal 'dbtu_'
# prefix followed by exactly 50 base64url characters ([A-Za-z0-9_-]), 55
# characters in total. Sent as 'Authorization: Token dbtu_...' (or Bearer)
# to the dbt platform APIs and used by the dbt CLI / dbt MCP server.
# - PREFIX, VENDOR-DOCUMENTED: dbt Labs' own group-training setup README
#   (github.com/dbt-labs) states that a PAT starts with the 'dbtu_' prefix,
#   as distinct from a service token; PATs are issued under Account
#   settings > API tokens > Personal tokens per the dbt docs.
# - WIDTH + ALPHABET, MEASURED: the vendor does not publish the body. Every
#   public value in a narrow single-prefix measurement was 50 characters of
#   [A-Za-z0-9_-]; the measured sources are not named because they hold
#   live tokens.
# - The service-token prefix 'dbtc_' is deliberately NOT matched: its body
#   was not measured.
#
# The body alphabet includes '_' and '-', so both guards refuse
# [A-Za-z0-9_-]: a 51st character matches nothing rather than being
# truncated. Confidence 0.95, no entropy gate. Severity high: a PAT acts
# as the user across every dbt account and project they can reach.

DBT_CLOUD_PERSONAL_ACCESS_TOKEN = SecretPattern(
    id="dbt_cloud_personal_access_token",
    name="dbt Platform Personal Access Token",
    description=(
        "dbt platform (dbt Cloud) personal access token — the literal 'dbtu_'"
        " prefix followed by exactly 50 base64url characters, 55 characters in"
        " total. Acts as the user against the dbt platform APIs: jobs, runs,"
        " environments, project metadata and the Semantic Layer."
    ),
    provider="dbt",
    severity="high",
    # Prefix per dbt Labs' own README (github.com/dbt-labs/dbt-cloud-group-training-setup).
    # Source: https://docs.getdbt.com/docs/dbt-cloud-apis/user-tokens
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>dbtu_[A-Za-z0-9_-]{50})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # vendor prefix plus fixed-width body carries the precision
    context_keywords=[
        "dbt",
        "DBT_TOKEN",
        "DBT_CLOUD_API_TOKEN",
        "getdbt.com",
        "dbt cloud",
        "personal access token",
    ],
    known_test_values={
        # Single-character masks. Built by concatenation.
        "db" + "tu_" + fill * 50
        for fill in ("x", "X", "0", "a")
    },
    recommendation=(
        "Revoke this personal access token in dbt (Account settings > API"
        " tokens > Personal tokens), create a replacement and update every"
        " CLI profile, CI secret or MCP config that uses it. Review recent job"
        " runs and environment changes for activity you do not recognise."
    ),
    tags=["data", "dbt", "analytics", "pat"],
)


# ===================================================
# LIGHTDASH
# ===================================================
# Lightdash (open-source BI) personal access tokens and service-account
# tokens: the literal 'ldpat_' (personal access token) or 'ldsvc_' (service
# account) prefix followed by exactly 32 lowercase hex characters (16 random
# bytes hex-encoded), 38 characters in total. Sent as
# 'Authorization: ApiKey ldpat_...' (or Bearer for service accounts) to the
# Lightdash REST API and used by the Lightdash CLI (LIGHTDASH_API_KEY).
# - PREFIXES, VENDOR SOURCE: the AuthTokenPrefix enum in Lightdash's own
#   MIT-licensed repository defines SERVICE_ACCOUNT = 'ldsvc_' and
#   PERSONAL_ACCESS_TOKEN = 'ldpat_'. The OAuth 'ldapp_' / 'ldref_' prefixes
#   are deliberately NOT matched (their bodies were not verified).
# - BODY, VENDOR SOURCE: PersonalAccessTokenModel.create() builds the token as
#   the prefix + crypto.randomBytes(16).toString('hex'); the service-accounts
#   doc states ldsvc_<32 hex>.
# - RECALL CAVEAT: PersonalAccessTokenModel.rotate() issues a bare 32-hex
#   token with no prefix; a bare 32-hex run is unshippable, so rotated PATs
#   are not covered by this pattern.
#
# Both guards refuse [A-Za-z0-9_]: a 33rd hex character matches nothing
# rather than being truncated. Confidence 0.95, no entropy gate (fixed-width
# hex behind a vendor prefix). Severity high: the token carries its
# creator's (or the service account's) access to every project, saved chart,
# dashboard and warehouse query the Lightdash instance exposes.

LIGHTDASH_PERSONAL_ACCESS_TOKEN = SecretPattern(
    id="lightdash_personal_access_token",
    name="Lightdash Personal Access / Service Account Token",
    description=(
        "Lightdash personal access token or service-account token — the literal"
        " 'ldpat_' or 'ldsvc_' prefix followed by exactly 32 lowercase hex"
        " characters, 38 characters in total. Grants API access to the"
        " Lightdash BI instance: projects, charts, dashboards and the warehouse"
        " queries they run."
    ),
    provider="lightdash",
    severity="high",
    # Prefixes per the AuthTokenPrefix enum; body per the vendor's generator,
    # packages/backend/src/models/DashboardModel/PersonalAccessTokenModel.ts
    # (crypto.randomBytes(16).toString('hex')). Independently authored.
    # Source: https://github.com/lightdash/lightdash/blob/main/packages/common/src/types/auth.ts
    regex=re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>(?:ldpat|ldsvc)_[0-9a-f]{32})"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # vendor prefix plus fixed-width hex body carries the precision
    context_keywords=[
        "lightdash",
        "LIGHTDASH_API_KEY",
        "LIGHTDASH_URL",
        "ApiKey",
        "Authorization",
        "service account",
        "personal access token",
    ],
    known_test_values={
        # Single-character masks for both prefixes. Built by concatenation so
        # no scannable token literal exists in source.
        "ld" + kind + "_" + fill * 32
        for kind in ("pat", "svc")
        for fill in ("0", "a", "f", "x")
    }
    | {
        # Sequential-hex placeholder shape.
        "ld" + kind + "_" + "0123456789abcdef" * 2
        for kind in ("pat", "svc")
    },
    recommendation=(
        "Revoke this token in Lightdash (Settings > Personal access tokens, or"
        " Organization settings > Service accounts for an ldsvc_ token), create"
        " a replacement with the shortest workable expiry and update"
        " LIGHTDASH_API_KEY wherever it is configured. Review recent query and"
        " content activity for actions you did not take."
    ),
    tags=["data", "lightdash", "analytics", "business-intelligence"],
)


# ===================================================
# FORMBRICKS API KEY — 'fbk_' (2026-11-09)
# ===================================================
# Formbricks (open-source survey / experience-management platform — the
# Typeform alternative, formbricks.com cloud or self-hosted) organization
# API key: the literal 'fbk_' prefix followed by exactly 43 base64url
# characters ([A-Za-z0-9_-]), 47 characters in total. Created under
# Organization settings > API keys and sent as 'x-api-key: fbk_...' (or
# 'Authorization: Bearer fbk_...') to the Management API, and read from
# FORMBRICKS_API_KEY by the vendor's MCP server, CLI and SDK examples. It
# acts with whatever per-environment read / write / manage permissions the
# key was granted — surveys, responses, contacts, webhooks — across every
# project the organization owns.
# - PREFIX + WIDTH + ALPHABET, VENDOR-STATED (source, not measured): in
#   formbricks/formbricks (AGPL-3.0 — read for FORMAT FACTS ONLY, no code
#   copied) apps/web/modules/organization/settings/api-keys/lib/api-key.ts
#   createApiKey() builds the secret as randomBytes(32).toString("base64url")
#   and returns the key as `fbk_${secret}`; apps/web/lib/crypto.ts
#   parseApiKeyV2() enforces the 'fbk_' prefix and a [A-Za-z0-9_-]+ secret.
#   32 random bytes in unpadded base64url is always exactly 43 characters,
#   so the body width is fixed by construction. The older v1 key format
#   (a bare hex string, no prefix) is unshippable and is NOT matched.
#
# The body alphabet includes '_' and '-', so both guards refuse
# [A-Za-z0-9_-]: a 42- or 44-character body matches nothing rather than
# being truncated, and 'fbk_' is never carved out of a longer identifier.
# Confidence 0.95, no entropy gate (a distinctive vendor prefix plus a
# fixed-width random body carries the precision). Severity high: an
# organization-level API key that can read every survey response — personal
# data — and, with write / manage permissions, alter surveys and webhooks.

FORMBRICKS_API_KEY = SecretPattern(
    id="formbricks_api_key",
    name="Formbricks API Key",
    description=(
        "Formbricks (open-source survey platform, cloud or self-hosted)"
        " organization API key — the literal 'fbk_' prefix followed by exactly"
        " 43 base64url characters, 47 characters in total. Sent as 'x-api-key:"
        " fbk_...' or 'Authorization: Bearer fbk_...' to the Management API;"
        " grants the key's per-environment read / write / manage access to"
        " surveys, responses, contacts and webhooks."
    ),
    provider="formbricks",
    severity="high",
    # Prefix and body per the vendor's own generator (createApiKey:
    # randomBytes(32).toString("base64url"), returned as fbk_<secret>) and
    # validator (apps/web/lib/crypto.ts parseApiKeyV2). Independently authored.
    # Source: https://github.com/formbricks/formbricks/blob/main/apps/web/modules/organization/settings/api-keys/lib/api-key.ts
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>fbk_[A-Za-z0-9_-]{43})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # vendor prefix plus fixed-width body carries the precision
    context_keywords=[
        "formbricks",
        "FORMBRICKS_API_KEY",
        "FORMBRICKS_HOST",
        "x-api-key",
        "formbricks.com",
        "management api",
        "api key",
    ],
    known_test_values={
        # Single-character masks — how docs and redacted configs render this
        # key. Built by concatenation so no scannable key literal sits in
        # source.
        "fb" + "k_" + fill * 43
        for fill in ("x", "X", "0", "a", "A")
    }
    | {
        # Sequential base64url fillers.
        "fb" + "k_" + (run * 5)[:43]
        for run in ("0123456789", "abcdefghij", "ABCDEFGHIJ")
    },
    recommendation=(
        "Delete this API key in Formbricks (Organization settings > API keys)"
        " and create a replacement with the narrowest per-environment"
        " permissions that still work, then update FORMBRICKS_API_KEY in every"
        " MCP config, CI secret, SDK integration and script that used it."
        " Review recent survey, response and webhook changes for activity you"
        " did not perform — the key could read every response in the"
        " organization."
    ),
    tags=["data", "formbricks", "surveys", "experience-management"],
)


# ===================================================
# RIOT GAMES API KEY — 'RGAPI-' (2026-11-09)
# ===================================================
# Riot Games developer API key (League of Legends / TFT / VALORANT APIs):
# the literal 'RGAPI-' prefix followed by a dashed 8-4-4-4-12 hex UUID, 42
# characters in all, sent as the X-Riot-Token header or the api_key query
# parameter to *.api.riotgames.com. Personal / development keys expire
# every 24 hours, production keys do not; a leak spends the owner's rate
# limit and can get the registered application suspended.
# - FORMAT: the riven crate's API docs (docs.rs) state keys "are obtained
#   from the Riot Developer Portal" and print the shape
#   RGAPI-01234567-89ab-cdef-0123-456789abcdef; Riot's own portal docs
#   publish no format. Width measured (every public sample 42 characters).
#
# Prefix + exact UUID layout, so confidence_base 0.95; a hex body cannot
# spell the FP-wordlist terms. Severity medium (short-lived dev keys, game
# data only). The riven doc example and an all-zero UUID are known test
# values; a 3.0-bit entropy gate sinks other masks.

RIOT_GAMES_API_KEY = SecretPattern(
    id="riot_games_api_key",
    name="Riot Games API Key",
    description=(
        "Riot Games developer API key — the literal 'RGAPI-' prefix followed by"
        " an 8-4-4-4-12 hex UUID (42 characters). Sent as X-Riot-Token to"
        " api.riotgames.com; development keys expire after 24 hours,"
        " production keys do not."
    ),
    provider="riot_games",
    severity="medium",
    # Source: https://docs.rs/riven/latest/riven/struct.RiotApi.html
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>RGAPI-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
        r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=3.0,  # random UUID keys score >= ~3.7 bits; masks fall below
    context_keywords=[
        "riot",
        "RIOT_API_KEY",
        "X-Riot-Token",
        "api.riotgames.com",
        "riotgames",
        "api_key",
    ],
    known_test_values={
        # The riven crate's documented example shape, and an all-zero UUID.
        "RGAPI" + "-" + "01234567-89ab-cdef-0123-456789abcdef",
        "RGAPI" + "-" + "00000000-0000-0000-0000-000000000000",
    },
    recommendation=(
        "Regenerate the key in the Riot Developer Portal"
        " (developer.riotgames.com), move it to a server-side secret store and"
        " never embed it in a client or public repository. Production keys"
        " should be rotated through the portal's application page."
    ),
    tags=["data", "riot_games", "gaming", "api"],
)


# ===================================================
# TOLGEE PERSONAL ACCESS TOKEN / PROJECT API KEY — 'tgpat_' / 'tgpak_'
# (2026-11-09)
# ===================================================
# Tolgee (open-source localization platform, app.tolgee.io or self-hosted)
# credentials, both sent as the X-API-Key header (and TOLGEE_API_KEY for
# the CLI / SDKs):
# - 'tgpat_' personal access token — acts as the user across every project
#   they can reach. Vendor source (tolgee/tolgee-platform, Apache-2.0):
#   security/constants.kt PAT_PREFIX = "tgpat_"; PatService.generateToken()
#   returns keyGenerator.generate(256), i.e. BigInteger(256 random bits)
#   .toString(32) — digits [0-9a-v], 52 wide (51 when the top digit is 0,
#   rarely shorter). The vendor docs print a 51-character example body.
# - 'tgpak_' project API key — scoped to one project. ApiKeyService
#   encodeKey() base32-encodes "<projectId>_<key>" (Guava base32, lower
#   case, no padding: [a-z2-7]) where key = BigInteger(130 bits)
#   .toString(32), so the width varies with the project id's digit count
#   (~44-60). The vendor docs print a 47-character example body.
#
# Six-character vendor prefixes, a body alphabet with no '_' / '-' /
# upper-case (snake_case and camelCase identifiers cannot fit), word guards
# on both sides, a 3.5-bit entropy gate (random bodies score >= ~4.2 bits)
# and confidence_base >= 0.90, above the 0.85 FP-wordlist gate (both
# alphabets can spell 'test' / 'demo'). The vendor docs' example values are
# known test values.

TOLGEE_PERSONAL_ACCESS_TOKEN = SecretPattern(
    id="tolgee_personal_access_token",
    name="Tolgee Personal Access Token",
    description=(
        "Tolgee personal access token — the literal 'tgpat_' prefix followed by"
        " 45-52 base-32 digits ([0-9a-v], a 256-bit random number). Sent as"
        " X-API-Key / TOLGEE_API_KEY; acts as the user across every Tolgee"
        " project they can reach."
    ),
    provider="tolgee",
    severity="high",
    # Source: https://github.com/tolgee/tolgee-platform/blob/main/backend/data/src/main/kotlin/io/tolgee/service/security/PatService.kt
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>tgpat_[0-9a-v]{45,52})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.92,
    entropy_threshold=3.5,  # random base-32 bodies score >= ~4.4 bits; masks fall below
    context_keywords=["tolgee", "TOLGEE_API_KEY", "X-API-Key", "app.tolgee.io", "tolgee.io"],
    known_test_values={
        # The example token printed in Tolgee's own docs, plus masks.
        "tgpat" + "_" + "c813fppevpm6smlv8gld2fqq7knqqfht5ri1vgo57gj6ivkbhp5",
        *("tgpat" + "_" + fill * 51 for fill in ("0", "a", "v")),
    },
    recommendation=(
        "Revoke the token in Tolgee (User settings > Personal Access Tokens),"
        " create a replacement with an expiry, and update every CLI config, CI"
        " job and SDK setup that used it."
    ),
    tags=["data", "tolgee", "localization", "i18n"],
)


TOLGEE_PROJECT_API_KEY = SecretPattern(
    id="tolgee_project_api_key",
    name="Tolgee Project API Key",
    description=(
        "Tolgee project API key — the literal 'tgpak_' prefix followed by"
        " 40-60 lower-case base32 characters ([a-z2-7], the encoded project id"
        " and a 130-bit random key). Sent as X-API-Key / TOLGEE_API_KEY;"
        " grants the key's scopes on one Tolgee project."
    ),
    provider="tolgee",
    severity="medium",
    # Source: https://github.com/tolgee/tolgee-platform/blob/main/backend/data/src/main/kotlin/io/tolgee/service/security/ApiKeyService.kt
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>tgpak_[a-z2-7]{40,60})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=3.5,  # random base32 bodies score >= ~4.2 bits; masks fall below
    context_keywords=[
        "tolgee",
        "TOLGEE_API_KEY",
        "VITE_APP_TOLGEE_API_KEY",
        "X-API-Key",
        "app.tolgee.io",
        "tolgee.io",
    ],
    known_test_values={
        # The example key printed in Tolgee's own docs, plus masks.
        "tgpak" + "_" + "mmztgz2hmaxts2rynu3w6zlkobsksksnfvg6mlrgq2gc2dq",
        *("tgpak" + "_" + fill * 47 for fill in ("a", "x", "2")),
    },
    recommendation=(
        "Delete the project API key in Tolgee (Project > Integrate / API keys),"
        " issue a replacement with the narrowest scopes, and keep it out of"
        " front-end bundles in production (in-context editing keys belong in"
        " development builds only)."
    ),
    tags=["data", "tolgee", "localization", "i18n"],
)


LOGSEQ_PERSONAL_ACCESS_TOKEN = SecretPattern(
    id="logseq_personal_access_token",
    name="Logseq Personal Access Token",
    description=(
        "Logseq DB Sync personal access token — the literal 'logseq_pat_' prefix"
        " followed by exactly 64 lowercase hex characters (32 random bytes),"
        " 75 characters in total. Sent as 'Authorization: Bearer <token>' to the"
        " Logseq DB Sync API and grants access to the user's synced graphs."
    ),
    provider="logseq",
    severity="high",
    # Prefix per deps/db-sync/src/logseq/db_sync/worker/auth.cljs
    # (personal-access-token-prefix); body per generate-token / random-hex 32 in
    # the handler below (getRandomValues bytes, each written as 2 lowercase hex
    # digits). Independently authored.
    # Source: https://github.com/logseq/logseq/blob/master/deps/db-sync/src/logseq/db_sync/worker/handler/personal_access_token.cljs
    regex=re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>logseq_pat_[0-9a-f]{64})"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # vendor prefix plus fixed-width hex body carries the precision
    context_keywords=[
        "logseq",
        "LOGSEQ_TOKEN",
        "LOGSEQ_PAT",
        "db-sync",
        "Authorization",
        "Bearer",
        "personal access token",
    ],
    known_test_values={
        # Single-character masks. Built by concatenation so no scannable token
        # literal exists in source.
        "logseq" + "_pat_" + fill * 64
        for fill in ("0", "a", "f", "x")
    }
    | {
        # Sequential-hex placeholder shape.
        "logseq" + "_pat_" + "0123456789abcdef" * 4,
    },
    recommendation=(
        "Revoke the token in Logseq (Settings > Personal access tokens for DB"
        " Sync), create a replacement and update every script or integration"
        " that used it. Review recent sync activity on your graphs for changes"
        " you did not make."
    ),
    tags=["data", "logseq", "notes", "sync", "pat"],
)


HOPPSCOTCH_PERSONAL_ACCESS_TOKEN = SecretPattern(
    id="hoppscotch_personal_access_token",
    name="Hoppscotch Personal Access Token",
    description=(
        "Hoppscotch personal access token — the literal 'pat-' prefix followed by a"
        " lowercase 8-4-4-4-12 hex UUID, 40 characters in total. Passed to the"
        " Hoppscotch CLI as 'hopp test <collection> --token <token>' and grants API"
        " access to the user's workspaces and collections."
    ),
    provider="hoppscotch",
    severity="high",
    # TOKEN_PREFIX = 'pat-' and the returned `${this.TOKEN_PREFIX}${createdPAT.token}`
    # in access-token.service.ts; body per prisma/schema.prisma, model
    # PersonalAccessToken, `token String @unique @default(uuid())`. The UUID body is
    # structural rather than high-entropy, so the bare-token base sits below the
    # long-prefix tier and context lifts it. Word/hyphen guards keep glpat- and
    # CFPAT- tails out; HubSpot's 'pat-na1-' / 'pat-eu1-' cannot match 8 hex.
    # Source: https://github.com/hoppscotch/hoppscotch/blob/main/packages/hoppscotch-backend/src/access-token/access-token.service.ts
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>pat-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.88,
    entropy_threshold=0.0,  # prefix plus fixed-width UUID carries the precision
    context_keywords=[
        "hoppscotch",
        "hopp",
        "HOPP_TOKEN",
        "--token",
        "personal access token",
    ],
    known_test_values={
        # Single-character UUID masks. Built by concatenation so no scannable
        # token literal exists in source.
        "pat" + "-" + "-".join(fill * n for n in (8, 4, 4, 4, 12))
        for fill in ("0", "a", "f", "x")
    },
    recommendation=(
        "Delete the token in Hoppscotch's personal access token settings, create a"
        " replacement and update every CI job or script that runs 'hopp test' with it."
        " Review your workspaces for collection or environment changes you did not make."
    ),
    tags=["data", "hoppscotch", "api-client", "pat"],
)


RILL_ACCESS_TOKEN = SecretPattern(
    id="rill_access_token",
    name="Rill Access Token",
    description=(
        "Rill Cloud access token — the literal 'rill_' prefix, a token-type tag"
        " ('usr' user, 'svc' service, 'dpl' deployment, 'mgc' magic/shareable"
        " link, 'mgs' magic session), '_', then a base-62 body of 50-54"
        " characters encoding a 16-byte token id plus a 24-byte random secret."
        " Sent as a Bearer token to the Rill admin API, the rill CLI and"
        " embedded dashboards."
    ),
    provider="rill",
    severity="critical",
    # Prefix and type tags per const Prefix and the Type constants; body per
    # String() = Prefix_Type_marshalBase62(40-byte payload), i.e. big.Int.Text(62)
    # over [0-9a-zA-Z] with no padding (54 chars, shorter when leading bytes are
    # zero). Independently authored; no third-party detector consulted.
    # Source: https://github.com/rilldata/rill/blob/main/admin/pkg/authtoken/authtoken.go
    regex=re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>rill_(?:usr|svc|dpl|mgc|mgs)_[0-9A-Za-z]{50,54})"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # vendor prefix + type tag + 50-54 base62 carries the precision
    context_keywords=[
        "rill",
        "RILL_ADMIN_TOKEN",
        "RILL_TOKEN",
        "rilldata",
        "Authorization",
        "Bearer",
        "access token",
    ],
    known_test_values={
        # The vendor's own doc-comment example in authtoken.go. Split so no
        # scannable token literal exists in source.
        "rill" + "_usr_" + "2Dws32dc2FxTThgCQjHerGM1rx9pJLCPQh5QbWjUiwpkZNkCCRrlrK",
    }
    | {
        # Single-character masks for every token type.
        "rill" + "_" + typ + "_" + fill * 54
        for typ in ("usr", "svc", "dpl", "mgc", "mgs")
        for fill in ("0", "a", "x", "X")
    },
    recommendation=(
        "Revoke the token in Rill Cloud (rill token revoke / rill service token"
        " revoke, or remove the shareable link for magic tokens), issue a"
        " replacement and update every script, CI job or embed that used it."
        " Review project access logs for activity you did not expect."
    ),
    tags=["data", "rill", "analytics", "bi", "bearer"],
)


SCRAPFLY_API_KEY = SecretPattern(
    id="scrapfly_api_key",
    name="Scrapfly API Key",
    description=(
        "Scrapfly API key — the literal 'scp-live-' or 'scp-test-' prefix"
        " followed by exactly 32 lowercase hex characters, 41 characters in all."
        " Passed as the 'key' parameter to the Scrapfly scrape, screenshot and"
        " extraction APIs and read from SCRAPFLY_API_KEY by the vendor SDKs; it"
        " bills scrape credits to the owning account. 'scp-test-' keys belong to"
        " the test environment but are still real credentials."
    ),
    provider="scrapfly",
    severity="high",
    # Format per the vendor's own leak guard in python-scrapfly: the regex
    # 'scp-(live|test)-[0-9a-f]{32}' labelled "a real api key, not a placeholder",
    # with 'scp-(live|test)-0{32}' allowlisted as the placeholder in
    # .internal-refs-allow; scrapfly-mcp checks the 'scp-' prefix. Independently
    # authored; no third-party detector consulted.
    # Source: https://github.com/scrapfly/python-scrapfly/blob/master/scripts/check-internal-refs.sh
    regex=re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>scp-(?:live|test)-[0-9a-f]{32})"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # literal prefix + environment tag + fixed 32 hex carries the precision
    context_keywords=[
        "scrapfly",
        "SCRAPFLY_API_KEY",
        "SCRAPFLY_KEY",
        "ScrapflyClient",
        "api key",
        "key",
    ],
    known_test_values={
        # The vendor's own allowlisted placeholder (0{32}) plus single-character
        # and sequential-hex masks. Built by concatenation so no scannable key
        # literal exists in source.
        "scp" + "-" + env + "-" + fill * 32
        for env in ("live", "test")
        for fill in ("0", "a", "f", "x")
    }
    | {
        "scp" + "-" + env + "-" + "0123456789abcdef" * 2
        for env in ("live", "test")
    },
    recommendation=(
        "Rotate the API key in the Scrapfly dashboard (Account > API key), then"
        " update every script, CI job and MCP or SDK config that used it. Review"
        " usage and billing for scrapes you did not run."
    ),
    tags=["data", "scrapfly", "web-scraping", "api-key"],
)


CRUNCHY_BRIDGE_API_KEY = SecretPattern(
    id="crunchy_bridge_api_key",
    name="Crunchy Bridge API Key",
    description=(
        "Crunchy Bridge API key — the literal 'cbkey_' prefix followed by exactly"
        " 43 base64url characters, 49 characters in all. Sent as a Bearer token"
        " to the Crunchy Bridge API and read from CRUNCHY_API_KEY by the vendor's"
        " examples; it is a long-lived account secret that can create, resize and"
        " destroy managed Postgres clusters and mint short-lived access tokens."
    ),
    provider="crunchy_bridge",
    severity="high",
    # The 'cbkey_' prefix is enforced by the vendor's own clients (bridge-cli
    # src/client/client.cr; terraform-provider-crunchybridge
    # internal/bridgeapi/client.go). The 43-character base64url body is taken
    # from the vendor's API docs example; older un-prefixed secrets are out of
    # scope. Independently authored; no third-party detector consulted.
    # Source: https://docs.crunchybridge.com/api-concepts/getting-started
    regex=re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>cbkey_[A-Za-z0-9_-]{43})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # literal prefix + fixed 43-char body carries the precision
    context_keywords=[
        "crunchybridge",
        "crunchy bridge",
        "CRUNCHY_API_KEY",
        "CB_API_KEY",
        "application_secret",
        "Bearer",
    ],
    known_test_values={
        # The key printed in the vendor's own API docs, plus single-character
        # masks. Built by concatenation so no scannable key literal exists in
        # source.
        "cbkey" + "_" + "Z8b1Vob2vx7TbT8Fqlgx" + "UAqZruRBLJRMBJKB_thw4uY",
    }
    | {"cbkey" + "_" + fill * 43 for fill in ("0", "a", "x", "X", "_", "-")},
    recommendation=(
        "Delete the API key in the Crunchy Bridge dashboard (Account settings >"
        " API Keys) and create a new one, then update every script, CI job and"
        " Terraform or CLI config that used it. Review the account's clusters"
        " and team activity for changes you did not make."
    ),
    tags=["data", "crunchy-bridge", "database", "postgres", "api-key"],
)

PAPRA_API_KEY = SecretPattern(
    id="papra_api_key",
    name="Papra API Key",
    description=(
        "Papra API key — the literal 'ppapi_' prefix followed by exactly 64"
        " alphanumeric characters, 70 characters in all. Sent as a Bearer token"
        " to the Papra document-management API and grants access to the"
        " organization's documents, within the permissions chosen for the key."
    ),
    provider="papra",
    severity="high",
    # API_KEY_PREFIX 'ppapi', API_KEY_TOKEN_LENGTH 64 and API_KEY_TOKEN_REGEX
    # in the vendor's own api-keys.constants.ts; api-keys.services.ts joins them
    # with '_' and draws the body from an A-Z a-z 0-9 alphabet.
    # Independently authored; no third-party detector consulted.
    # Source: https://github.com/papra-hq/papra/blob/main/apps/papra-server/src/modules/api-keys/api-keys.constants.ts
    regex=re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>ppapi_[A-Za-z0-9]{64})"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # vendor prefix plus fixed 64-char body carries the precision
    context_keywords=[
        "papra",
        "PAPRA_API_KEY",
        "PAPRA_API_TOKEN",
        "api key",
        "Bearer",
    ],
    known_test_values={
        # Single-character masks. Built by concatenation so no scannable key
        # literal exists in source.
        "ppapi" + "_" + fill * 64
        for fill in ("0", "a", "x", "X")
    },
    recommendation=(
        "Delete the API key in Papra's API keys settings and create a new one with"
        " only the permissions it needs, then update every script and integration"
        " that used it. Review the organization's documents for access or changes"
        " you did not make."
    ),
    tags=["data", "papra", "documents", "api-key"],
)


register(
    CLICKHOUSE_CLOUD_API_SECRET_KEY,
    PLANETSCALE_API_TOKEN,
    PLANETSCALE_OAUTH_TOKEN,
    PLANETSCALE_PASSWORD,
    POSTHOG_PROJECT_API_KEY,
    POSTHOG_PERSONAL_API_KEY,
    # 2026-08-07 — PostHog secret API token (phs_), the feature-flag
    # local-evaluation credential; distinct from phc_ and phx_ above
    POSTHOG_SECRET_API_TOKEN,
    # 2026-09-29 — PostHog OAuth access (pha_) and refresh (phr_) tokens
    POSTHOG_OAUTH_ACCESS_TOKEN,
    POSTHOG_OAUTH_REFRESH_TOKEN,
    POSTMAN_API_TOKEN,
    # 2026-10-13 — Postman collection access key (PMAT-)
    POSTMAN_COLLECTION_ACCESS_KEY,
    ALGOLIA_API_KEY,
    CONTENTFUL_DELIVERY_API_TOKEN,
    PINECONE_API_KEY,
    TURBOPUFFER_API_KEY,
    CHROMA_API_KEY,
    # Batch 8 — vendor-sourced patterns (2026-06-22)
    TYPEFORM_PERSONAL_ACCESS_TOKEN,
    # Batch 10 — vendor-sourced patterns (2026-07-06)
    CLOUDINARY_URL,
    # 2026-07-10 — Frame.io developer token (prefix-anchored, vendor SDK sourced)
    FRAMEIO_DEVELOPER_TOKEN,
    # Batch 12 — vendor-sourced patterns (2026-07-13)
    APIFY_API_TOKEN,
    # 2026-11-03 — Apify Proxy password ('apify_proxy_' + 36 alphanumeric; the
    # proxy-URL password per the vendor's own proxy usage guide, distinct prefix
    # from the apify_api_ token above)
    APIFY_PROXY_PASSWORD,
    # 2026-07-27 — Databento API key (vendor SDK enforces the exact 32-char length)
    DATABENTO_API_KEY,
    # 2026-08-01 — Contentful Management personal access token (CFPAT- prefix,
    # distinct from the context-gated read-only delivery token above)
    CONTENTFUL_MANAGEMENT_PERSONAL_ACCESS_TOKEN,
    # 2026-08-10 — Ghost Admin API key (structurally anchored 24hex:64hex, the
    # only prefix-less pattern in this module; the 26-hex Content key is excluded)
    GHOST_ADMIN_API_KEY,
    # 2026-08-21 — Tableau personal access token secret (prefixless fixed-width
    # composite, 22 base64 + '==:' + 32 mixed-case alnum; vendor REST API ref)
    TABLEAU_PERSONAL_ACCESS_TOKEN_SECRET,
    # 2026-08-26 — Dub API key (prefix + exact nanoid(24) body; the fixed width
    # is also what excludes Dub's public dub_pk_ / dub_app_ identifiers)
    DUB_API_KEY,
    # 2026-08-27 — Outline API key (ol_api_ + vendor-pinned 38-char base62 body;
    # the prefixless legacy form is deliberately not registered)
    OUTLINE_API_KEY,
    # 2026-08-28 — Metabase API key (mb_ + deterministic 44-char padded base64
    # body; the schema's permissive user-supplied form is deliberately excluded)
    METABASE_API_KEY,
    # 2026-09-14 — Builder.io private API key ('bpk-' + exactly 32 lowercase
    # hex; the pinned body keeps Skyscanner Backpack 'bpk-' CSS classes out)
    BUILDER_IO_PRIVATE_API_KEY,
    # 2026-10-19 — dbt platform personal access token ('dbtu_' + 50 base64url;
    # prefix per dbt Labs' own README, width measured; 'dbtc_' not encoded).
    DBT_CLOUD_PERSONAL_ACCESS_TOKEN,
    # 2026-10-31 — Lightdash personal access / service-account token ('ldpat_'
    # / 'ldsvc_' + 32 lowercase hex; per the vendor's own generator).
    LIGHTDASH_PERSONAL_ACCESS_TOKEN,
    # 2026-11-09 — Formbricks organization API key ('fbk_' + 43 base64url =
    # 47 chars; prefix, width and alphabet per the vendor's own generator).
    FORMBRICKS_API_KEY,
    # 2026-11-09 — Riot Games API key ('RGAPI-' + 8-4-4-4-12 hex UUID).
    RIOT_GAMES_API_KEY,
    # 2026-11-09 — Tolgee personal access token ('tgpat_' + 45-52 base-32
    # digits; per the vendor's own PatService generator).
    TOLGEE_PERSONAL_ACCESS_TOKEN,
    # 2026-11-09 — Tolgee project API key ('tgpak_' + 40-60 lowercase base32;
    # per the vendor's own ApiKeyService encodeKey()).
    TOLGEE_PROJECT_API_KEY,
    # 2026-11-15 — Logseq DB Sync personal access token ('logseq_pat_' + 64
    # lowercase hex = 75 chars; per the vendor's own generate-token).
    LOGSEQ_PERSONAL_ACCESS_TOKEN,
    # 2026-11-18 — Hoppscotch personal access token ('pat-' + lowercase UUID =
    # 40 chars; per the vendor's own access-token.service.ts + prisma schema).
    HOPPSCOTCH_PERSONAL_ACCESS_TOKEN,
    # 2026-11-20 — Rill access token ('rill_' + usr|svc|dpl|mgc|mgs + '_' +
    # 50-54 base62; per the vendor's own authtoken.go String()).
    RILL_ACCESS_TOKEN,
    # 2026-12-05 — Scrapfly API key ('scp-live-' / 'scp-test-' + 32 lowercase
    # hex = 41 chars; per the vendor's own internal-refs leak guard).
    SCRAPFLY_API_KEY,
    # 2026-12-06 — Crunchy Bridge API key ('cbkey_' + 43 base64url = 49 chars;
    # prefix enforced by the vendor's CLI and Terraform provider, width per the
    # vendor's API docs example).
    CRUNCHY_BRIDGE_API_KEY,
    # 2026-12-30 — Papra API key ('ppapi_' + 64 alphanumeric = 70 chars;
    # per the vendor's own api-keys.constants.ts).
    PAPRA_API_KEY,
)
