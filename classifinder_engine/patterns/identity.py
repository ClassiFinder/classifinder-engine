"""
ClassiFinder — Enterprise Identity & Collaboration Patterns (Batch 4 Part 2.4)

Patterns for enterprise identity, collaboration, and customer-facing SaaS:
Atlassian (Jira/Confluence), 1Password, HubSpot, Mapbox, MaxMind, Zendesk.

Pattern design notes:
- Atlassian: modern ATATT3 prefix shipped; legacy 24-char (20-alphanum + 4-hex)
  format deliberately omitted as too generic.
- 1Password: two distinct token types — secret keys (A3- prefix, hyphenated
  blocks) and service-account tokens (ops_eyJ JWT-like prefix).
- Most others use vendor-specific prefixes or context-gated structural shapes.
- Body shapes from Betterleaks MIT cmd/generate/config/rules/*.go.
- Test fixtures use clearly-synthetic patterns.
"""

import re

from .registry import SecretPattern, register

# ===================================================
# ATLASSIAN (Jira / Confluence)
# ===================================================

ATLASSIAN_API_TOKEN = SecretPattern(
    id="atlassian_api_token",
    name="Atlassian API Token (Jira/Confluence)",
    description=(
        "Atlassian API token with ATATT3 prefix (186 alphanumeric/special chars)."
        " Used to authenticate against Jira, Confluence, and Bitbucket Cloud APIs."
    ),
    provider="atlassian",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/atlassian.go) — ATATT3 prefix.
    # Two BL variants exist; we ship only the modern ATATT3 prefix. Legacy 24-char
    # (20-alphanum + 4-hex) is too generic to ship without high FP risk.
    regex=re.compile(
        r"(?P<secret>ATATT3[A-Za-z0-9_\-=]{186})"
        r"(?![A-Za-z0-9_\-=])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=3.5,
    context_keywords=["atlassian", "confluence", "jira", "bitbucket", "ATATT3"],
    known_test_values=set(),
    recommendation=(
        "Revoke this Atlassian API token at id.atlassian.com/manage-profile/security/api-tokens."
    ),
    tags=["identity", "atlassian", "collaboration"],
)


# ===================================================
# 1PASSWORD
# ===================================================

ONEPASSWORD_SECRET_KEY = SecretPattern(
    id="1password_secret_key",
    name="1Password Secret Key",
    description=(
        "1Password Secret Key with A3- prefix (hyphenated alphanumeric blocks)."
        " Used to derive encryption keys for a 1Password account — critical if leaked."
    ),
    provider="1password",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/1password.go) — A3- prefix.
    # Hyphens are purely for readability; matching the standard 6-6-5-5-5-5 hyphenated form,
    # plus the compact 6-11-5-5-5 form (second and third blocks joined), per the gitleaks (MIT)
    # 1password-secret-key rule and its test examples.
    regex=re.compile(
        r"(?P<secret>A3-(?:[A-Z0-9]{6}-[A-Z0-9]{11}(?:-[A-Z0-9]{5}){3}"
        r"|[A-Z0-9]{5,8}(?:-[A-Z0-9]{5,8}){4,6}))"
        r"(?![A-Z0-9\-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=3.5,
    context_keywords=["1password", "onepassword", "secret_key", "1PASSWORD_SECRET_KEY"],
    known_test_values=set(),
    recommendation=(
        "If a 1Password Secret Key is leaked, sign out all devices, change the"
        " account password, and rotate the Secret Key via My Profile."
        " The Secret Key combined with the master password derives encryption keys."
    ),
    tags=["identity", "1password", "password-manager"],
)


ONEPASSWORD_SERVICE_ACCOUNT_TOKEN = SecretPattern(
    id="1password_service_account_token",
    name="1Password Service Account Token",
    description=(
        "1Password service account token with ops_eyJ prefix (JWT-like base64 body, 250+ chars)."
        " Used by automation to access 1Password vaults — high privilege."
    ),
    provider="1password",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/1password.go) — ops_eyJ prefix.
    # eyJ is base64-encoded "{", indicating a JWT-like structure following the ops_ prefix.
    regex=re.compile(
        r"(?P<secret>ops_eyJ[A-Za-z0-9+/=_\-]{250,})"
        r"(?![A-Za-z0-9+/=_\-])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=4.0,
    context_keywords=["1password", "service_account", "OP_SERVICE_ACCOUNT_TOKEN", "ops_"],
    known_test_values=set(),
    recommendation=(
        "Revoke this 1Password service account token in the 1Password admin console"
        " under Integrations > Service Accounts."
    ),
    tags=["identity", "1password", "service-account"],
)


# ===================================================
# HUBSPOT
# ===================================================

HUBSPOT_API_KEY = SecretPattern(
    id="hubspot_api_key",
    name="HubSpot API Key",
    description=(
        "HubSpot API key (UUID format, context-gated near hubspot keyword)."
        " Used to authenticate against HubSpot's CRM APIs."
    ),
    provider="hubspot",
    severity="high",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/hubspot.go) — context-gated UUID.
    regex=re.compile(
        r"(?:"
        r"(?:HUBSPOT[_-]?(?:API[_-]?KEY|TOKEN|HAPIKEY)|hubspot.*key|hubspot.*token)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"
        r"(?![0-9a-fA-F\-])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.85,
    entropy_threshold=0.0,
    context_keywords=["hubspot", "hapikey", "CRM"],
    known_test_values=set(),
    recommendation=(
        "Rotate this HubSpot API key in account settings under Integrations > API Key."
    ),
    tags=["identity", "hubspot", "crm"],
)


# ===================================================
# MAPBOX
# ===================================================

MAPBOX_API_TOKEN = SecretPattern(
    id="mapbox_api_token",
    name="Mapbox API Token",
    description=(
        "Mapbox API token with pk. prefix (60 alphanumeric + . + 22 alphanumeric)."
        " Used for Mapbox geospatial APIs (maps, geocoding, navigation)."
    ),
    provider="mapbox",
    severity="high",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/mapbox.go) — pk. prefix.
    regex=re.compile(
        r"(?P<secret>pk\.[A-Za-z0-9]{60}\.[A-Za-z0-9]{22})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=["mapbox", "geospatial", "MAPBOX_TOKEN", "pk."],
    known_test_values=set(),
    recommendation=(
        "Rotate this Mapbox token at account.mapbox.com under Access tokens."
    ),
    tags=["identity", "mapbox", "geospatial"],
)


# ===================================================
# MAXMIND
# ===================================================

MAXMIND_LICENSE_KEY = SecretPattern(
    id="maxmind_license_key",
    name="MaxMind License Key",
    description=(
        "MaxMind license key (6-alphanumeric + _ + 29-alphanumeric + _mmk suffix)."
        " Used to download MaxMind GeoIP database updates."
    ),
    provider="maxmind",
    severity="medium",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/maxmind.go) — _mmk suffix.
    regex=re.compile(
        r"(?P<secret>[A-Za-z0-9]{6}_[A-Za-z0-9]{29}_mmk)"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=4.0,
    context_keywords=["maxmind", "geoip", "license_key", "MAXMIND_LICENSE_KEY"],
    known_test_values=set(),
    recommendation=(
        "Rotate this MaxMind license key in account.maxmind.com under My License Key."
    ),
    tags=["identity", "maxmind", "geoip"],
)


# ===================================================
# ZENDESK
# ===================================================

ZENDESK_SECRET_KEY = SecretPattern(
    id="zendesk_secret_key",
    name="Zendesk Secret Key",
    description=(
        "Zendesk secret key (40 alphanumeric chars, context-gated near zendesk keyword)."
        " Used to authenticate against Zendesk support/ticketing APIs."
    ),
    provider="zendesk",
    severity="high",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/zendesk.go) — context-gated 40-char.
    regex=re.compile(
        r"(?:"
        r"(?:ZENDESK[_-]?(?:SECRET[_-]?KEY|API[_-]?KEY|TOKEN)|zendesk.*key|zendesk.*token|zendesk.*secret)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>[A-Za-z0-9]{40})"
        r"(?![A-Za-z0-9])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.80,
    entropy_threshold=3.5,
    context_keywords=["zendesk", "support", "ticketing"],
    known_test_values=set(),
    recommendation=(
        "Rotate this Zendesk secret key in the Admin Center under Apps and integrations > APIs."
    ),
    tags=["identity", "zendesk", "support"],
)


# ===================================================
# ASANA
# ===================================================

ASANA_PAT = SecretPattern(
    id="asana_pat",
    name="Asana Personal Access Token",
    description=(
        "Asana Personal Access Token with 0/ prefix followed by 32-64 hex chars."
        " Detected when Asana context keywords are present."
        " Grants access to Asana project management APIs."
    ),
    provider="asana",
    severity="high",
    # Independently authored — context-gated with 0/ prefix per Asana developer
    # documentation (https://developers.asana.com/docs/personal-access-token).
    # Asana docs note that token formats may change; this covers the observed 0/ format.
    regex=re.compile(
        r"(?:"
        r"(?:ASANA_PAT|ASANA_ACCESS_TOKEN|ASANA_TOKEN|asana.*token|asana.*key)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>0/[a-f0-9]{32,64})"
        r"(?![a-f0-9/])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.75,
    entropy_threshold=3.5,
    context_keywords=["asana", "ASANA_PAT", "ASANA_TOKEN", "ASANA_ACCESS_TOKEN"],
    known_test_values=set(),
    recommendation=(
        "Revoke this token at app.asana.com/0/my-apps under Personal Access Tokens."
    ),
    tags=["identity", "asana", "project-management"],
)


# ===================================================
# HASURA
# ===================================================

HASURA_ADMIN_SECRET = SecretPattern(
    id="hasura_admin_secret",
    name="Hasura Admin Secret",
    description=(
        "Hasura GraphQL Engine admin secret."
        " Detected by HASURA_GRAPHQL_ADMIN_SECRET env var or x-hasura-admin-secret header."
        " Grants unrestricted access to the Hasura GraphQL API and underlying database."
    ),
    provider="hasura",
    severity="critical",
    # Independently authored — env-var-style pattern gated on HASURA_GRAPHQL_ADMIN_SECRET,
    # as documented at https://hasura.io/docs/latest/deployment/graphql-engine-flags/reference/.
    regex=re.compile(
        r"(?P<context_key>"
        r"(?:HASURA_GRAPHQL_ADMIN_SECRET|x-hasura-admin-secret)"
        r")"
        r"[\s]*[=:\"'\s]+"
        r"(?P<secret>[^\s\"'#]{8,128})"
        r"[\"']?",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.88,
    entropy_threshold=1.5,
    context_keywords=["hasura", "HASURA_GRAPHQL_ADMIN_SECRET", "x-hasura-admin-secret", "graphql"],
    known_test_values={
        "password",
        "secret",
        "changeme",
        "admin",
        "myadminsecret",
    },
    recommendation=(
        "Rotate the Hasura admin secret by updating the HASURA_GRAPHQL_ADMIN_SECRET env var"
        " and redeploying. Enable JWT or webhook auth as the primary auth mode."
    ),
    tags=["identity", "hasura", "graphql"],
)


# ===================================================
# JUMPCLOUD
# ===================================================

JUMPCLOUD_API_KEY = SecretPattern(
    id="jumpcloud_api_key",
    name="JumpCloud API Key",
    description=(
        "JumpCloud API key, a 40-character hex string."
        " Detected when preceded by JumpCloud-specific context keywords."
        " Grants access to JumpCloud directory and identity APIs."
    ),
    provider="jumpcloud",
    severity="high",
    # Independently authored — context-gated 40-char hex per JumpCloud API
    # documentation (https://docs.jumpcloud.com/api/1.0/).
    regex=re.compile(
        r"(?:"
        r"(?:JUMPCLOUD_API_KEY|jumpcloud.*key|jumpcloud.*token)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>[a-f0-9]{40})"
        r"(?![a-f0-9])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.80,
    entropy_threshold=3.5,
    context_keywords=["jumpcloud", "JUMPCLOUD_API_KEY"],
    known_test_values=set(),
    recommendation=(
        "Revoke this key in the JumpCloud Admin Console under API Settings."
    ),
    tags=["identity", "jumpcloud", "directory"],
)


# ===================================================
# CLICKUP
# ===================================================

CLICKUP_PAT = SecretPattern(
    id="clickup_pat",
    name="ClickUp Personal API Token",
    description=(
        "ClickUp personal API token with pk_ prefix followed by a numeric user ID"
        " and a 32-character alphanumeric hash."
        " The numeric segment after pk_ is structurally distinct from Stripe's"
        " pk_live_ and pk_test_ prefixes — no collision risk."
    ),
    provider="clickup",
    severity="high",
    # Vendor-published format — pk_<numeric_user_id>_<hash> per ClickUp API documentation
    # (https://developer.clickup.com/). The numeric segment after pk_ is structurally
    # distinct from Stripe's pk_live_ and pk_test_ prefixes (no collision risk).
    regex=re.compile(
        r"(?P<secret>pk_[0-9]+_[A-Za-z0-9]{32})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.93,
    entropy_threshold=0.0,
    context_keywords=["clickup", "CLICKUP_API_KEY", "ClickUp"],
    known_test_values=set(),
    recommendation=(
        "Revoke this token at app.clickup.com under Settings > Apps."
        " Generate a new token and update your integrations."
    ),
    tags=["identity", "clickup", "project-management"],
)


# ===================================================
# ONFIDO (Batch 8 — 2026-06-22)
# ===================================================

ONFIDO_API_TOKEN = SecretPattern(
    id="onfido_api_token",
    name="Onfido API Token",
    description=(
        "Onfido identity-verification API token with an 'api_live.' or"
        " 'api_sandbox.' prefix followed by the token body. Grants access to"
        " Onfido's KYC / identity-check APIs."
    ),
    provider="onfido",
    severity="high",
    # Source: https://documentation.onfido.com/api/3.6.0/
    regex=re.compile(
        r"(?P<secret>api_(?:live|sandbox)\.[A-Za-z0-9_\-]{20,})"
        r"(?![A-Za-z0-9_\-])",
        re.ASCII,
    ),
    confidence_base=0.85,
    entropy_threshold=0.0,
    context_keywords=["onfido", "ONFIDO_API_TOKEN", "api_token", "identity"],
    known_test_values={
        "api_live.AbCdEfGhIjKlMnOpQrStUvWx",
    },
    recommendation=(
        "Revoke this token in the Onfido dashboard under Settings > Tokens and"
        " issue a replacement."
    ),
    tags=["identity", "onfido", "kyc"],
)


# ===================================================
# SALESFORCE (Batch 12 — 2026-07-13; structural, '!'-anchored)
# ===================================================

SALESFORCE_ACCESS_TOKEN = SecretPattern(
    id="salesforce_access_token",
    name="Salesforce Access Token",
    description=(
        "Salesforce OAuth access token / session ID — a 15-character org/session"
        " prefix (starting with '00'), a literal '!' delimiter at index 15, and a"
        " long signed tail. The '!' delimiter is the structural anchor and is what"
        " distinguishes it from other '00'-prefixed identifiers. Grants API access"
        " to the Salesforce org for the token's session scope."
    ),
    provider="salesforce",
    severity="high",
    # Salesforce OAuth token / session-ID format: a '00'-prefixed org/session id,
    # a '!' separator, then a signed tail. Deliberately does NOT overlap the
    # keyword-gated Okta '00' token (okta_api_token), which lacks the '!' and
    # matches a 40-char [A-Za-z0-9_-] body — this pattern anchors on the '!'.
    # Source: https://help.salesforce.com/s/articleView?id=sf.remoteaccess_oauth_tokens.htm
    # Independently authored — anchored on the '!' delimiter at index 15 + 96+ tail.
    regex=re.compile(
        r"(?P<secret>00[A-Za-z0-9]{13}![A-Za-z0-9._]{96,})(?![A-Za-z0-9._])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=3.0,
    context_keywords=["salesforce", "sfdc", "access_token", "instance_url", "force.com"],
    known_test_values={
        # Synthetic — fixed 'D'*13 prefix body + 'A'*96 tail, concatenated so the
        # source literal is never a real-looking token. Down-scores to ~0.15.
        "00" + "D" * 13 + "!" + "A" * 96,
    },
    recommendation=(
        "Revoke this token / session in Salesforce Setup under Session Management"
        " (or the connected app's OAuth usage) and re-authenticate the integration."
    ),
    tags=["identity", "salesforce", "crm"],
)


# ===================================================
# ADOBE (Batch 12 — 2026-07-13; prefix-anchored)
# ===================================================

ADOBE_OAUTH_CLIENT_SECRET = SecretPattern(
    id="adobe_oauth_client_secret",
    name="Adobe OAuth Server-to-Server Client Secret",
    description=(
        "Adobe OAuth Server-to-Server (and Adobe I/O) client secret — the literal"
        " 'p8e-' prefix followed by a 32-character body. Paired with a client ID"
        " to obtain access tokens for Adobe APIs (Creative Cloud, Document"
        " Services, etc.). Prefix-anchored on 'p8e-'; leaking one lets an attacker"
        " mint access tokens for the integration."
    ),
    provider="adobe",
    severity="high",
    # Source: https://developer.adobe.com/developer-console/docs/guides/authentication/ServerToServerAuthentication/
    # (Adobe Developer Console — OAuth Server-to-Server client secrets carry the
    # 'p8e-' prefix). Independently authored — anchored on the 'p8e-' prefix so it
    # does not collide with any Adobe detector matching a bare 32-hex value.
    regex=re.compile(
        r"(?P<secret>p8e-[A-Za-z0-9-]{32})(?![A-Za-z0-9-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=3.0,
    context_keywords=["adobe", "p8e-", "client_secret", "ims-na1", "adobe.io"],
    known_test_values={
        # Synthetic — clearly-fake all-'A' body, concatenated. Down-scores to ~0.15.
        "p8e-" + "A" * 32,
    },
    recommendation=(
        "Revoke this secret in the Adobe Developer Console under your project's"
        " OAuth Server-to-Server credential and generate a new client secret."
    ),
    tags=["identity", "adobe", "oauth"],
)


# ===================================================
# ZOHO (2026-07-27)
# ===================================================

ZOHO_OAUTH_TOKEN = SecretPattern(
    id="zoho_oauth_token",
    name="Zoho OAuth Token",
    description=(
        "Zoho OAuth token — the literal '1000.' portal segment followed by two"
        " dot-separated 32-character lowercase-hex segments. Zoho's own OAuth"
        " documentation publishes concrete values in this shape for the"
        " access_token, the refresh_token, and the authorization grant code, so"
        " one pattern covers all three. Access tokens are bearer credentials for"
        " every Zoho API (CRM, Mail, Desk, Books, WorkDrive) and expire after an"
        " hour; refresh tokens carry the same shape but do not expire, so a"
        " leaked one grants indefinite access to the connected org's data until"
        " it is revoked. The non-secret client_id shares the '1000.' lead but is"
        " a single uppercase-alphanumeric segment with no second dot, so the"
        " two-segment lowercase-hex requirement excludes it by construction."
    ),
    provider="zoho",
    severity="high",
    # Zoho's OAuth docs print real-shaped example tokens rather than
    # placeholders: access_token "1000.<32 hex>.<32 hex>" and refresh_token in
    # the identical shape. The leading segment is the literal "1000.", the
    # charset is lowercase hex (not alphanumeric), and each segment is exactly
    # 32 characters. Independently authored — no third-party detector was
    # consulted. Boundaries are asymmetric on purpose: the lookbehind also
    # rejects a preceding '.' so the pattern cannot fire on a slice of a longer
    # dotted blob, and the lookahead rejects a following '.<word char>' for the
    # same reason while still allowing a sentence-ending period.
    # Format per https://www.zoho.com/accounts/protocol/oauth/web-apps/access-token-expiry.html
    regex=re.compile(
        r"(?<![A-Za-z0-9._-])"
        r"(?P<secret>1000\.[a-f0-9]{32}\.[a-f0-9]{32})"
        r"(?!\.?[A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,  # '1000.' lead + rigid 32/32 lowercase-hex structure
    entropy_threshold=0.0,
    context_keywords=[
        "zoho",
        "zohoapis",
        "ZOHO_REFRESH_TOKEN",
        "access_token",
        "refresh_token",
    ],
    known_test_values={
        # Zoho's own published documentation examples — the most-copied values
        # of this shape, so they are registered as test values and down-score to
        # ~0.15. Built by concatenation so no scannable token literal exists in
        # source.
        "1000." + "2deaf8d0c268e3c85daa2a013a843b10" + "." + "703adef2bb337b8ca36cfc5d7b83cf24",
        "1000." + "86a03ca5dbfccb7445b1889b8215efb0" + "." + "cad9e1ae4989a1196fe05aa729fcb4e1",
        "1000." + "18e983526f0ca8575ea9c53b0cd5bb58" + "." + "1bd83a6f2e22c3a7e1309d96ae439cc1",
        # Synthetic all-zero placeholder in the documented shape.
        "1000." + "0" * 32 + "." + "0" * 32,
    },
    recommendation=(
        "Revoke this token from the Zoho API Console (Self Client / connected"
        " app > revoke) or by calling the OAuth revoke endpoint, then re-run the"
        " authorization flow to issue a replacement. Audit recent API activity on"
        " the affected Zoho org for unauthorized record or mailbox access."
    ),
    tags=["identity", "zoho", "oauth"],
)


# ===================================================
# AUTHRESS (2026-07-27)
# ===================================================

AUTHRESS_SERVICE_CLIENT_ACCESS_KEY = SecretPattern(
    id="authress_service_client_access_key",
    name="Authress Service Client Access Key",
    description=(
        "Authress (authress.io) service client access key — a single opaque"
        " string that packs four dot-separated segments: the 'sc_' service"
        " client id, a short key id, an account id beginning with the literal"
        " 'acc' and a separator, and finally a base64-encoded PKCS#8 private"
        " key. That last segment is the actual signing material: whoever holds"
        " it can mint Authress access tokens for any user or role in the"
        " account, which makes this a full authorization-system compromise —"
        " severity is critical."
        " The 'sc_' prefix on its own is far too generic to detect safely, so"
        " this pattern requires the entire four-segment structure including the"
        " literal 'acc' marker in segment three. Do not relax it to a bare"
        " 'sc_' plus alphanumerics; that shape is a false-positive factory."
    ),
    provider="authress",
    severity="critical",
    # Independently authored from Authress's own service-client access-key
    # documentation, which describes the access key as the concatenation of the
    # service client id ('sc_' prefixed), the key id, the account id ('acc'
    # prefixed), and the base64 PKCS#8 private key, joined with '.' separators.
    # The full four-segment structure is required on purpose — 'sc_' alone
    # matches far too much ordinary text. No third-party detector was consulted.
    # Source: https://authress.io/knowledge-base/docs/authorization/service-clients/access-keys
    regex=re.compile(
        r"(?<![0-9A-Za-z_])"
        r"(?P<secret>sc_[0-9A-Za-z]{5,30}\.[0-9A-Za-z]{4,6}\."
        r"acc[_-][0-9a-z-]{10,32}\.[0-9A-Za-z+/_=-]{30,120})"
        r"(?![0-9A-Za-z+/=])",
        re.ASCII,
    ),
    confidence_base=0.95,  # four-segment structure with two literal markers is unique
    entropy_threshold=0.0,  # structure is the anchor; the key segment is base64
    context_keywords=[
        "authress",
        "AUTHRESS_ACCESS_KEY",
        "serviceClientAccessKey",
        "accessKey",
        "authorization",
    ],
    known_test_values={
        # Synthetic four-segment placeholder in the documented shape, assembled
        # by concatenation. Down-scores to ~0.15.
        "sc_" + "AbCdEfGhIjKlMnOp" + "." + "xY3z" + "."
        + "acc_" + "a1b2c3d4e5f6g7h8" + "."
        + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
    },
    recommendation=(
        "Delete this service client's access key in the Authress management"
        " portal (Clients > the affected service client > Access keys) and"
        " generate a new one — the leaked segment is a private signing key, so"
        " rotating it is the only remediation. Then review Authress audit logs"
        " for tokens minted by this client and confirm none were unexpected."
    ),
    tags=["identity", "authress", "authorization"],
)


# ===================================================
# UNKEY
# ===================================================

UNKEY_ROOT_KEY = SecretPattern(
    id="unkey_root_key",
    name="Unkey Root Key",
    description=(
        "Unkey (unkey.com) root key — the literal 'unkey_' prefix followed by 24"
        " Bitcoin-base58 characters, 30 in total. A root key administers the whole"
        " workspace: it can mint, revoke and read every API key Unkey manages for the"
        " account, so leaking one compromises every downstream API it protects."
    ),
    provider="unkey",
    severity="critical",
    # Charset is Bitcoin base58, taken from Unkey's own key-generation module:
    # the standard alphabet EXCLUDES the four visually ambiguous characters
    # 0 (zero), O (capital o), I (capital i) and l (lowercase L). Using a plain
    # [A-Za-z0-9] class here would be wrong — it would accept bodies the
    # generator can never emit.
    # Source: https://github.com/unkeyed/unkey/blob/main/web/internal/keys/src/v1.ts
    regex=re.compile(
        r"(?<![0-9A-Za-z_])"
        r"(?P<secret>unkey_[1-9A-HJ-NP-Za-km-z]{24})"
        r"(?![0-9A-Za-z])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # vendor prefix + fixed base58 length are the anchor
    context_keywords=[
        "unkey",
        "UNKEY_ROOT_KEY",
        "root_key",
        "api_key",
        "workspace",
    ],
    known_test_values={"unkey_" + "1" * 24},
    recommendation=(
        "Revoke this root key in the Unkey dashboard under Settings > Root Keys and"
        " issue a replacement. Then audit the workspace's key-creation and"
        " key-verification logs for activity you do not recognize."
    ),
    tags=["identity", "unkey", "api-key-management"],
)


# ===================================================
# HUBSPOT — PRIVATE APP ACCESS TOKEN
# ===================================================

HUBSPOT_PRIVATE_APP_TOKEN = SecretPattern(
    id="hubspot_private_app_token",
    name="HubSpot Private App Access Token",
    description=(
        "HubSpot private app access token — a region prefix ('pat-na1-' or 'pat-eu1-')"
        " followed by a canonical 8-4-4-4-12 hex UUID, 44 characters in total. This is"
        " the credential that replaced HubSpot's deprecated bare-UUID API key; it carries"
        " whatever CRM scopes the private app was granted, commonly full read/write on"
        " contacts, companies and deals."
    ),
    provider="hubspot",
    severity="high",
    # Prefix-anchored, unlike the pre-existing context-gated bare-UUID
    # hubspot_api_key above: the region tag makes the token self-identifying,
    # so no surrounding keyword is needed. The two published regions are
    # na1 (North America) and eu1 (Europe).
    # Source: https://developers.hubspot.com/docs/guides/apps/private-apps/overview
    regex=re.compile(
        r"(?<![0-9A-Za-z\-])"
        r"(?P<secret>pat-(?:na1|eu1)-"
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"
        r"(?![0-9a-fA-F\-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=["hubspot", "private_app", "HUBSPOT_TOKEN", "crm", "Authorization"],
    known_test_values={"pat-na1-" + "00000000-0000-0000-0000-000000000000"},
    recommendation=(
        "Rotate this token in HubSpot under Settings > Integrations > Private Apps >"
        " the affected app > Auth. Then review the app's call log for requests you do"
        " not recognize."
    ),
    tags=["identity", "hubspot", "crm", "private-app"],
)


# ===================================================
# HCAPTCHA — SITEVERIFY SECRET KEY
# ===================================================

HCAPTCHA_SITEVERIFY_SECRET_KEY = SecretPattern(
    id="hcaptcha_siteverify_secret_key",
    name="hCaptcha Siteverify Secret Key",
    description=(
        "hCaptcha server-side secret key, the credential POSTed as 'secret' to"
        " https://api.hcaptcha.com/siteverify. Two live shapes: the legacy/standard"
        " '0x' + 40 hex characters, and the current enterprise 'ES_' + 32 hex"
        " characters. Detected only when an hCaptcha context word ('hcaptcha' or"
        " 'siteverify') precedes the value on the same line — the '0x' + 40-hex form is"
        " byte-identical to a public Ethereum wallet ADDRESS, which is not a secret and"
        " appears freely in ordinary text, so matching it bare would be an FP cannon."
    ),
    provider="hcaptcha",
    severity="medium",
    # Context-gated on purpose, following the ethereum_private_key precedent in
    # payment.py: the '0x' + 40-hex branch has exactly the shape of an Ethereum
    # address, so an ungated format-only regex would fire on every wallet address,
    # contract address and block-explorer link in ordinary text. Requiring an
    # hCaptcha-specific word before the value makes an uncontextualised address
    # unmatchable rather than merely low-confidence. The vendor's published dummy
    # secret (all zeros) is registered as a known test value below.
    # Source: https://docs.hcaptcha.com/ (Developer Guide — siteverify secret key)
    regex=re.compile(
        r"(?:hcaptcha|siteverify)"
        r"[^\n]{0,60}?"
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>0x[a-fA-F0-9]{40}|ES_[a-fA-F0-9]{32})"
        r"(?![a-fA-F0-9])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.80,
    entropy_threshold=3.0,
    context_keywords=[
        "hcaptcha",
        "HCAPTCHA_SECRET",
        "siteverify",
        "captcha",
        "hcaptcha.com",
    ],
    known_test_values={
        # Vendor-published dummy secret from the hCaptcha test key pairs.
        # Written by concatenation so no contiguous key literal exists in source.
        "0x" + "0" * 40,
    },
    recommendation=(
        "Rotate this secret key in the hCaptcha dashboard (Settings > Secret Key) and"
        " update every server that calls https://api.hcaptcha.com/siteverify. The secret"
        " authenticates verification calls, so a leaked one lets a third party verify"
        " tokens against your account and burn your verification quota."
    ),
    tags=["identity", "hcaptcha", "captcha", "anti-bot"],
)


# ===================================================
# AGE (2026-08-24)
# ===================================================

# An age secret key IS the decryption identity: whoever holds it can decrypt
# every file, backup or SOPS-managed secrets tree encrypted to the matching
# public recipient, retroactively and undetectably. Hence critical.
#
# The format is Bech32 as specified by C2SP's age specification: a human-
# readable part, the '1' separator, then the data part. For a secret key the HRP
# is the uppercase 'AGE-SECRET-KEY-', and the data part is exactly 58 characters
# — 52 Bech32 characters carrying the 32-byte X25519 scalar (32 bytes = 256
# bits, and Bech32 packs 5 bits per character, so ceil(256/5) = 52) plus the
# 6-character Bech32 checksum. That 58 is therefore a derived constant, not a
# width measured off one sample.
#
# The charset is the Bech32 data alphabet, uppercased, and it is deliberately
# NOT [A-Z0-9]: Bech32 excludes '1', 'B', 'I' and 'O' precisely because they are
# visually ambiguous. Spelling the 32 permitted characters out is what makes the
# pattern reject a masked or hand-typed lookalike.
#
# Anchoring on 'AGE-SECRET-KEY-1' rather than 'AGE-SECRET-KEY-' is load-bearing:
# the post-quantum variant published alongside it uses the HRP
# 'AGE-SECRET-KEY-PQ-' with a 60-character data part, so a prefix-only anchor
# would half-match a PQ key and report a truncated, wrong span. Requiring the
# '1' separator and exactly 58 data characters makes the PQ form unmatchable; a
# test pins that.
#
# The public half of the pair ('age1...') is a RECIPIENT, not a credential, and
# is deliberately not registered — reporting it would be reporting a public key
# as a leak.

AGE_SECRET_KEY = SecretPattern(
    id="age_secret_key",
    name="age Secret Key",
    description=(
        "age encryption secret key — the Bech32 string 'AGE-SECRET-KEY-1'"
        " followed by 58 Bech32 data characters (a 32-byte X25519 scalar plus"
        " checksum). This is the private decryption identity: it decrypts every"
        " file, backup or SOPS-managed secrets tree encrypted to the matching"
        " 'age1...' recipient, including ciphertext captured before the leak was"
        " noticed."
    ),
    provider="age",
    severity="critical",
    # Bech32 structure, the 'AGE-SECRET-KEY-' human-readable part and the data
    # charset are from C2SP's age specification; the 58-character data width is
    # derived from it (52 characters for a 256-bit scalar at 5 bits per Bech32
    # character, plus the 6-character checksum). The boundary guards, the
    # confidence and the known_test_values are ClassiFinder's own.
    # Source: https://github.com/C2SP/C2SP/blob/main/age.md
    regex=re.compile(
        r"(?<![A-Za-z0-9])"
        r"(?P<secret>AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58})"
        r"(?![A-Z0-9])",
        re.ASCII,
    ),
    # Prefix-anchored tier. A 16-character literal prefix plus a checksummed
    # fixed-width body is about as unambiguous as a detector gets, and 0.95 sits
    # well above the 0.85 FP-wordlist gate so a key in a *test* fixture or
    # *demo* runbook is never silently priced below threshold.
    confidence_base=0.95,
    # 0.0 on purpose: the body is a fixed-width Bech32-checksummed value, so an
    # entropy floor could only ever sink legitimate keys.
    entropy_threshold=0.0,
    context_keywords=[
        "age",
        "age-keygen",
        "AGE_SECRET_KEY",
        "sops",
        "identity",
        "recipient",
    ],
    known_test_values={
        # The key the age specification itself publishes as its worked example —
        # the most copy-pasted value of this shape. Assembled by concatenation so
        # no contiguous key-shaped literal exists in this repository, which also
        # keeps third-party push-protection scanners blind to it. ~0.15.
        "AGE-SECRET-KEY-"
        + "1GFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPQ4EGAEX",
    },
    recommendation=(
        "An age key cannot be revoked — there is no registry to revoke it in."
        " Generate a fresh identity with `age-keygen`, re-encrypt every file"
        " that named the old recipient to the new one (for SOPS, `sops updatekeys`"
        " across the tree), and then treat everything the old key could decrypt"
        " as compromised and rotate those underlying credentials too, since any"
        " ciphertext an attacker already copied stays decryptable forever."
        " Delete the exposed identity file and purge it from shell history, CI"
        " logs and any git history it reached."
    ),
    tags=["identity", "age", "encryption", "private-key"],
)


# ===================================================
# 42 INTRA (2026-08-24)
# ===================================================

# The 42 School Intra OAuth application credential pair is unusual and is the
# reason this pattern has to be precise: the two halves are the SAME shape apart
# from one leading character. 'u-s4t2ud-<64 hex>' is the application UID, which
# is PUBLIC and appears in front-end code by design, while 's-s4t2ud-<64 hex>'
# is the client SECRET. A detector anchored on 's4t2ud-' alone would report
# every published UID as a leak.
#
# So the leading 's-' is load-bearing, and the left guard is what stops it being
# satisfied by the tail of something longer. A UID is asserted as a negative.
#
# Two secret prefixes are covered: 's-s4t2ud-' and 's-s4t2af-'. The body is 64
# lowercase hex characters — a 32-byte value — and the charset is deliberately
# not widened to [0-9a-fA-F], because 42's own values are lowercase and the
# narrow class is what rejects uppercase-masked placeholders.

INTRA42_CLIENT_SECRET = SecretPattern(
    id="intra42_client_secret",
    name="42 Intra OAuth Client Secret",
    description=(
        "42 School Intra OAuth application client secret — 's-s4t2ud-' (or"
        " 's-s4t2af-') followed by 64 lowercase hex characters. Paired with the"
        " public 'u-s4t2ud-' application UID, it completes the client-credentials"
        " exchange and yields Intra API tokens that can read student, project and"
        " campus data on behalf of the registered application."
    ),
    provider="intra42",
    severity="high",
    # Prefix and the 64-lowercase-hex body are 42 Intra's own credential shape,
    # as carried in published application configuration. The leading 's-'
    # discriminator against the public 'u-' UID, the boundary guards, the
    # confidence and the known_test_values are ClassiFinder's own.
    # Source: https://github.com/pulgamecanica/42Portfolio/discussions/13
    regex=re.compile(
        r"(?<![A-Za-z0-9])"
        r"(?P<secret>s-s4t2(?:ud|af)-[a-f0-9]{64})"
        r"(?![a-f0-9])",
        re.ASCII,
    ),
    # Prefix-anchored tier: a nine-character literal prefix plus a fixed 64-hex
    # width. Above the 0.85 FP-wordlist gate, which matters here because 42
    # applications are routinely registered with "test" in the name.
    confidence_base=0.95,
    # 0.0 on purpose: fixed-width hex body; an entropy floor could only sink
    # legitimate secrets.
    entropy_threshold=0.0,
    context_keywords=[
        "intra",
        "42",
        "client_secret",
        "API_42_SECRET",
        "s4t2ud",
        "oauth",
    ],
    known_test_values={
        # The zero-filled placeholder shape used when the secret is redacted.
        # Assembled by concatenation. Down-scores to ~0.15.
        "s-s4t2ud-" + "0" * 64,
    },
    recommendation=(
        "Regenerate the application's secret on the 42 Intra applications page"
        " (the UID stays the same — only the secret rotates) and update every"
        " server-side deployment that holds it. The secret must never reach"
        " front-end code or a mobile bundle: only the UID is public. Review the"
        " application's API usage for calls you did not make while it was"
        " exposed."
    ),
    tags=["identity", "intra42", "oauth", "education"],
)


# ===================================================
# LOGIN WITH AMAZON — ACCESS TOKEN (2026-09-01)
# ===================================================
# Amazon publishes this format in prose rather than by example: an access token
# is "an alphanumeric code 350 characters or more in length, with a maximum size
# of 2048 bytes" and access tokens "begin with the characters Atza|".
#
# BOTH published bounds describe the WHOLE token, prefix included, so both are
# restated here for the BODY with the 5-character 'Atza|' subtracted: 345..2043.
# Requiring 350 body characters would miss a token of exactly 350 characters --
# the shortest shape the vendor says it mints -- and allowing 2048 body
# characters would accept one five bytes past the documented ceiling. The token
# is ASCII, so the byte cap and a character count coincide.
#
# The body charset is a deliberate SUPERSET of base64 and base64url. "Alphanumeric"
# is demonstrably loose: the vendor's own example body carries a hyphen
# ("Atza|IQEBLjAsAhRmHjNgHpi0U-Dme37rR6CuUpSR..."), and Amazon separately warns
# that access tokens "contain characters that are outside the allowed range for
# URLs" and must be URL-encoded. Narrowing to the characters visible in one
# truncated example would risk missing real tokens; the precision here comes from
# the vendor-unique 'Atza|' anchor plus a 345-character floor, not the alphabet.
#
# '|' is deliberately EXCLUDED from the body, which pins the token to exactly one
# pipe. No published example carries a second, and admitting '|' would let a
# 345+ character run swallow neighbouring fields of a pipe-delimited log line.
#
# The 'Atzr|' REFRESH token shares the body shape and the 2048-byte ceiling and
# outlives the access token's 3600 seconds. It is a real, separate credential
# and is matched by its own sibling pattern (AMAZON_LWA_REFRESH_TOKEN, below).
# This pattern must never claim it; a test pins that so a refresh token is never
# silently mislabelled as an access token.
#
# The percent-encoded spelling ('Atza%7C...') is knowingly left undetected: the
# engine has no URL decoder, that gap is engine-wide rather than this pattern's,
# and a second alternation for it would add prose-matching surface for no anchor.

AMAZON_LWA_ACCESS_TOKEN = SecretPattern(
    id="amazon_lwa_access_token",
    name="Login with Amazon Access Token",
    description=(
        "Login with Amazon (LwA) OAuth 2.0 access token, anchored on the public"
        " 'Atza|' prefix followed by 345-2043 further characters. A bearer token"
        " that authorizes calls against the customer's Amazon profile and every"
        " scope the customer granted the application -- including the Selling"
        " Partner API -- for its one-hour lifetime."
    ),
    provider="amazon",
    severity="high",
    # Prefix, the 350-character floor, the 2048-byte ceiling and the bearer
    # semantics are Amazon's own published facts. The boundary guards, the
    # charset superset, the exclusion of '|' from the body, the subtraction of
    # the 5-character prefix from both published bounds, the confidence tier and
    # the known_test_values are ClassiFinder's own. '=' is deliberately absent
    # from the LEFT guard although it is a body character, because
    # 'access_token=Atza|...' is the most common carrier there is.
    # Source: https://developer.amazon.com/docs/login-with-amazon/access-token.html
    regex=re.compile(
        r"(?<![0-9A-Za-z+/_-])"
        r"(?P<secret>Atza\|[0-9A-Za-z+/=_-]{345,2043})"
        r"(?![0-9A-Za-z+/=_-])",
        re.ASCII,
    ),
    # Prefix-anchored tier. 'Atza|' is a vendor-unique five-character literal and
    # the 345-character floor is longer than any incidental run, so the pattern
    # cannot fire on prose or on a truncated documentation literal. 0.95 is also
    # a floor rather than a preference: below 0.85 the FP-wordlist penalty
    # (-0.40) would sink a real token sitting in a test / demo / staging context.
    confidence_base=0.95,
    # 0.0 on purpose: the body is a long random run in a fixed alphabet, so any
    # entropy floor a placeholder failed would also sink real tokens.
    entropy_threshold=0.0,
    context_keywords=[
        "access_token",
        "login with amazon",
        "lwa",
        "amazon",
        "x-amz-access-token",
        "bearer",
    ],
    known_test_values={
        # Minimum-width single-character masks -- the shapes redacted logs and
        # documentation use. Assembled by concatenation. Down-score to ~0.15.
        # The vendor's own published example needs no entry: it is elided after
        # 36 body characters and is structurally unmatchable.
        "Atza" + "|" + "x" * 345,
        "Atza" + "|" + "X" * 345,
        "Atza" + "|" + "0" * 345,
        "Atza" + "|" + "A" * 345,
    },
    recommendation=(
        "Treat the customer's session as compromised: an LwA access token is a"
        " bearer credential and replaying it needs nothing else. Access tokens"
        " expire after 3600 seconds and cannot be revoked individually, so"
        " revoke the application's authorization for the affected customer"
        " (or rotate the LwA client secret if the token was minted by a leaked"
        " refresh token), then audit the profile and Selling Partner API calls"
        " made while it was exposed. Never place the token in a URL, a log line"
        " or front-end code -- pass it in the Authorization or"
        " x-amz-access-token header and hold it in a secret manager."
    ),
    tags=["identity", "amazon", "oauth", "lwa", "access-token"],
)


# --- Login with Amazon refresh token -------------------------------------
#
# The long-lived half of the Login with Amazon OAuth 2.0 pair. The vendor
# publishes this format in PROSE rather than by example, and states it as an
# explicit INHERITANCE from the access token:
# developer.amazon.com/docs/login-with-amazon/refresh-token.html says "Refresh
# tokens follow the same format as access tokens, except they begin with the
# string 'Atzr|'" and "Refresh tokens have a maximum size of 2048 bytes". The
# 350-character floor is therefore transitively vendor-attested rather than
# extrapolated: access-token.html states verbatim that "An access token is an
# alphanumeric code 350 characters or more in length, with a maximum size of
# 2048 bytes", and the refresh page inherits that format wholesale.
#
# The prefix is corroborated INDEPENDENTLY by a worked token-endpoint response
# on the authorization-code-grant page, which prints an access token and a
# refresh token side by side:
#   {"access_token":"Atza|IQEBLjAsAhRmHjNgHpi0U-Dme37rR6CuUpSR...",
#    "token_type":"bearer","expires_in":3600,
#    "refresh_token":"Atzr|IQEBLzAtAhRPpMJxdwVz2Nn6f2y-tpJX2DeX..."}
# So the prefix has both a prose statement and a real example behind it.
#
# BOTH published bounds describe the WHOLE token, prefix included, so both are
# restated here for the BODY with the 5-character 'Atzr|' subtracted: 345..2043
# -- byte-for-byte the sibling's window, because the vendor says the formats
# are the same. Requiring 350 body characters would miss a token of exactly 350
# characters; allowing 2048 body characters would accept one five bytes past
# the documented ceiling. The token is ASCII, so the byte cap and a character
# count coincide.
#
# The body charset is the same deliberate SUPERSET of base64 and base64url the
# sibling uses, and it is confirmed for THIS credential rather than borrowed:
# the vendor's own refresh_token example body carries a hyphen
# ("...2Nn6f2y-tpJX2DeX"), so "alphanumeric" is demonstrably loose here too.
# '|' is deliberately EXCLUDED from the body, pinning the token to exactly one
# pipe, so a 345+ character run can never swallow neighbouring fields of a
# pipe-delimited log line.
#
# SEVERITY is 'critical' where the access token is 'high', and that gap is the
# vendor's own prose rather than an assertion: "Refresh tokens are valid
# indefinitely, unless the user has removed the website or mobile app from the
# list of allowed apps for their account." A leaked refresh token mints fresh
# access tokens forever, so it is a long-lived credential, not an hour-scale
# bearer token -- the same reasoning that puts github_oauth_refresh_token at
# 'critical' beside its hour-scale user token.
#
# The sibling AMAZON_LWA_ACCESS_TOKEN anchors on 'Atza|' and cannot match this
# value; a test pins both directions so neither pattern claims the other's
# token, and the pair in one token-endpoint response is reported as two
# distinct findings.
#
# The percent-encoded spelling ('Atzr%7C...') is knowingly left undetected, the
# same engine-wide gap as the sibling: the engine has no URL decoder, and a
# second alternation would add prose-matching surface for no anchor.

AMAZON_LWA_REFRESH_TOKEN = SecretPattern(
    id="amazon_lwa_refresh_token",
    name="Login with Amazon Refresh Token",
    description=(
        "Login with Amazon (LwA) OAuth 2.0 refresh token, anchored on the"
        " public 'Atzr|' prefix followed by 345-2043 further characters. Valid"
        " indefinitely until the customer removes the application from their"
        " allowed-apps list, and exchangeable on demand for fresh access"
        " tokens carrying every scope the customer granted -- including the"
        " Selling Partner API."
    ),
    provider="amazon",
    severity="critical",
    # Prefix, the inherited 350-character floor, the 2048-byte ceiling and the
    # indefinite validity are Amazon's own published facts. The boundary
    # guards, the charset superset, the exclusion of '|' from the body, the
    # subtraction of the 5-character prefix from both published bounds, the
    # confidence tier and the known_test_values are ClassiFinder's own. '=' is
    # deliberately absent from the LEFT guard although it is a body character,
    # because 'refresh_token=Atzr|...' is the most common carrier there is.
    # Source: https://developer.amazon.com/docs/login-with-amazon/refresh-token.html
    regex=re.compile(
        r"(?<![0-9A-Za-z+/_-])"
        r"(?P<secret>Atzr\|[0-9A-Za-z+/=_-]{345,2043})"
        r"(?![0-9A-Za-z+/=_-])",
        re.ASCII,
    ),
    # Prefix-anchored tier, identical to the sibling. 'Atzr|' is a vendor-unique
    # five-character literal and the 345-character floor is longer than any
    # incidental run, so the pattern cannot fire on prose or on a truncated
    # documentation literal. 0.95 is also a floor rather than a preference:
    # below 0.85 the FP-wordlist penalty (-0.40) would sink a real token
    # sitting in a test / demo / staging context.
    confidence_base=0.95,
    # 0.0 on purpose: the body is a long random run in a fixed alphabet, so any
    # entropy floor a placeholder failed would also sink real tokens.
    entropy_threshold=0.0,
    context_keywords=[
        "refresh_token",
        "login with amazon",
        "lwa",
        "amazon",
        "grant_type",
        "access_token",
    ],
    known_test_values={
        # Minimum-width single-character masks -- the shapes redacted logs and
        # documentation use. Assembled by concatenation. Down-score to ~0.15.
        # The vendor's own published example needs no entry: it is elided after
        # 36 body characters and is structurally unmatchable.
        "Atzr" + "|" + "x" * 345,
        "Atzr" + "|" + "X" * 345,
        "Atzr" + "|" + "0" * 345,
        "Atzr" + "|" + "A" * 345,
    },
    recommendation=(
        "Treat this as a durable compromise, not a session leak: an LwA refresh"
        " token is valid indefinitely and mints fresh access tokens on demand,"
        " so waiting out the access token's 3600 seconds fixes nothing. Have"
        " the customer remove the application from their allowed-apps list (or"
        " revoke the application's authorization for that customer) to void the"
        " token, rotate the LwA client secret if it may have leaked alongside,"
        " then audit the profile and Selling Partner API calls made while it"
        " was exposed. Store refresh tokens in a secret manager, never in a"
        " log line, a URL or front-end code."
    ),
    tags=["identity", "amazon", "oauth", "lwa", "refresh-token"],
)


# ===================================================
# OCULUS / META QUEST — APP ACCESS TOKEN (2026-10-26)
# ===================================================

# Meta's server-to-server platform docs: the app access token "follows this
# format: OC|$APPID|$APPSECRET". The app ID is a 15-17 digit Meta app ID and
# the app secret a 32-character alphanumeric string, so the token embeds the
# app secret verbatim — leaking it leaks the secret.

OCULUS_APP_ACCESS_TOKEN = SecretPattern(
    id="oculus_app_access_token",
    name="Oculus App Access Token",
    description=(
        "Oculus / Meta Quest platform app access token, 'OC|<app id>|<app"
        " secret>'. Authenticates server-to-server calls to graph.oculus.com"
        " (achievements, entitlements, IAP) and contains the app secret itself."
    ),
    provider="oculus",
    severity="high",
    # Format per Meta's own S2S basics page ("OC|$APPID|$APPSECRET"); the
    # digit and secret widths and the guards are ours.
    # Source: https://developers.meta.com/vr/documentation/spatial-sdk/ps-s2s-basics/
    regex=re.compile(
        r"(?<![A-Za-z0-9|])(?P<secret>OC\|[0-9]{15,17}\|[A-Za-z0-9]{32})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=[
        "oculus",
        "access_token",
        "graph.oculus.com",
        "meta",
        "quest",
    ],
    known_test_values={
        "OC|" + "1234567898014273|5f8730a4n51c5f8v8122aaf971b937e7",
        "OC|" + "0" * 16 + "|" + "0" * 32,
    },
    recommendation=(
        "Reset the app secret in the Meta Quest developer dashboard (API page)"
        " — the token embeds it, so the secret itself is exposed — and update"
        " every server that builds the OC| token from it."
    ),
    tags=["identity", "oculus", "meta"],
)



# ===================================================
# MAPBOX SECRET ACCESS TOKEN (2026-09-07)
# ===================================================

# The dangerous half of the Mapbox token pair. MAPBOX_API_TOKEN above covers
# 'pk.' PUBLIC tokens, which are meant to ship in client-side JavaScript and
# are at most a billing-abuse problem. A SECRET token starts with 'sk.' and is
# never meant to leave a server: it carries write scopes — tokens:write (mint
# further tokens), uploads:write, styles:write, datasets:write — so a leak is
# account takeover of the Mapbox account, not just quota theft. Hence critical
# where the public token is high.
#
# THE ANCHOR IS 'sk.eyJ', NOT 'sk.'. A bare two-character 'sk' plus a dot is a
# weak anchor with real collision surface. The payload segment of a Mapbox
# token is base64url of a JSON object, so it ALWAYS begins 'eyJ' — the base64url
# encoding of '{"' — which turns a two-character prefix into a five-character
# one for free, and is a fact about the encoding rather than an observation
# about sampled keys.
#
# The dot separator is also what keeps this disjoint from the two other 'sk'
# credentials in the registry: OpenAI's key is 'sk-' (hyphen) and Stripe's is
# 'sk_live_' / 'sk_test_' (underscore). Neither can produce 'sk.', and tests
# pin all three directions along with the 'pk.' sibling.
#
# The {29,125} body window puts the whole payload segment at 32..128 characters
# including the 'eyJ'; the signature is 20..30. Both boundary guards carry the
# base64url charset so a token is never carved out of a longer run.

MAPBOX_SECRET_ACCESS_TOKEN = SecretPattern(
    id="mapbox_secret_access_token",
    name="Mapbox Secret Access Token",
    description=(
        "Mapbox SECRET access token — 'sk.' followed by a base64url JSON"
        " payload (which therefore always opens 'eyJ') and a signature"
        " segment. Unlike the public 'pk.' token, a secret token is never meant"
        " to reach a browser: it carries write scopes such as tokens:write,"
        " uploads:write, styles:write and datasets:write, so a leaked one can"
        " mint further tokens and take over the Mapbox account rather than"
        " merely burn its quota."
    ),
    provider="mapbox",
    severity="critical",
    # Mapbox's own access-token reference states that all secret access tokens
    # start with 'sk'; the payload is base64url-encoded JSON, which is why it
    # always begins 'eyJ'. Segment widths, boundary guards, confidence and
    # known_test_values are ClassiFinder's own.
    # Source: https://docs.mapbox.com/api/accounts/tokens/
    regex=re.compile(
        r"(?<![0-9A-Za-z._-])"
        r"(?P<secret>sk\.eyJ[0-9A-Za-z_-]{29,125}\.[0-9A-Za-z_-]{20,30})"
        r"(?![0-9A-Za-z_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # 'sk.eyJ' plus two bounded base64url segments
    context_keywords=[
        "mapbox",
        "MAPBOX_TOKEN",
        "MAPBOX_SECRET_TOKEN",
        "secret access token",
        "sk.",
        "geospatial",
    ],
    known_test_values={
        # Single-character masks in the exact two-segment shape, as Mapbox
        # tutorials and redacted .env files render a secret token.
        # confidence_base 0.95 sits above the 0.85 FP-wordlist gate
        # (scanner.py), so the wordlist never gets a chance to price a mask
        # down; pinned here, they land at ~0.15. Assembled by concatenation so
        # no contiguous token-shaped literal is committed to source.
        "sk." + "eyJ" + "x" * 29 + "." + "x" * 20,
        "sk." + "eyJ" + "X" * 29 + "." + "X" * 20,
        "sk." + "eyJ" + "0" * 29 + "." + "0" * 20,
    },
    recommendation=(
        "Delete this token at account.mapbox.com under Access tokens — a"
        " secret token cannot be rotated in place — and issue a replacement"
        " scoped to only what the workload needs. Then check the account's"
        " token list for tokens you did not create: if the leaked token held"
        " tokens:write, an attacker could have minted persistent ones of their"
        " own. Review uploads, styles and datasets for unexpected changes, and"
        " move the replacement into a server-side secret store — a secret"
        " token must never be shipped to a browser."
    ),
    tags=["identity", "mapbox", "geospatial", "secret-token"],
)


# ===================================================
# BITWARDEN SECRETS MANAGER ACCESS TOKEN (2026-09-18)
# ===================================================

# Bitwarden Secrets Manager is Bitwarden's machine-secrets product: a machine
# account holds access tokens, and the `bws` CLI, the SDKs and the CI
# integrations (GitHub Actions `bitwarden/sm-action`, Kubernetes operator,
# Ansible) read one from BWS_ACCESS_TOKEN to fetch every secret the machine
# account can see.
#
# THE SHAPE IS THE VENDOR'S. Bitwarden's access-token help page prints a full
# token, and the vendor's own parser (bitwarden/sdk-internal,
# crates/bitwarden-core/src/auth/access_token.rs) fixes the structure: split on
# ':' into the credential and the encryption key; split the credential on '.'
# into exactly three parts — a version that must be "0", the access-token id
# (a UUID) and the client secret; the encryption key is base64 of 16 bytes.
# Net: '0.' + UUID + '.' + 30 [A-Za-z0-9] + ':' + 24-character standard
# base64 ending '==', 94 characters.
#
# THE SPAN COVERS BOTH HALVES. Before this pattern only generic_api_key_env
# fired, and its span stopped at ':', leaving the encryption-key half — the
# part that decrypts the secrets — unredacted.
#
# The last body character of a 16-byte base64 value can only be A, Q, g or w
# (its low four bits are padding), so the key is pinned to 21 characters plus
# one of those, then '=='. The leading guard refuses [A-Za-z0-9_.-] so a
# version-like '10.' or a dotted identifier never starts a match; the trailing
# guard refuses [A-Za-z0-9+/=_-] so a longer base64 run matches nothing rather
# than being truncated.
#
# Severity critical: the token reads (and, with write access, changes) every
# secret in the projects its machine account is granted.

BITWARDEN_SECRETS_MANAGER_ACCESS_TOKEN = SecretPattern(
    id="bitwarden_secrets_manager_access_token",
    name="Bitwarden Secrets Manager Access Token",
    description=(
        "Bitwarden Secrets Manager machine-account access token — '0.' + the"
        " access-token UUID + '.' + a 30-character client secret + ':' + a"
        " 24-character base64 encryption key, 94 characters in total. Read"
        " from BWS_ACCESS_TOKEN by the bws CLI, SDKs and CI integrations; it"
        " both authenticates and decrypts every secret the machine account can"
        " access."
    ),
    provider="bitwarden",
    severity="critical",
    # Structure per the vendor's own parser, bitwarden/sdk-internal
    # crates/bitwarden-core/src/auth/access_token.rs (version "0", UUID id,
    # client secret, ':' + 16-byte base64 encryption key). Guards,
    # confidence and known_test_values are ClassiFinder's own.
    # Source: https://bitwarden.com/help/access-tokens/
    regex=re.compile(
        r"(?<![A-Za-z0-9_.-])"
        r"(?P<secret>0\.[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
        r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\.[A-Za-z0-9]{30}"
        r":[A-Za-z0-9+/]{21}[AQgw]==)"
        r"(?![A-Za-z0-9+/=_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # the four-part composite structure carries the precision
    context_keywords=[
        "bitwarden",
        "BWS_ACCESS_TOKEN",
        "bws",
        "secrets manager",
        "access_token",
        "machine account",
    ],
    known_test_values={
        # The vendor's published examples: the access-tokens help page and
        # the sdk-internal access_token.rs test fixture.
        "0.48c78342-1635-48a6-accd-afbe01336365."
        "C0tMmQqHnAp1h0gL8bngprlPOYutt0:B3h5D+YgLvFiQhWkIq6Bow==",
        "0.ec2c1d46-6a4b-4751-a310-af9601317f2d."
        "C2IgxjjLF7qSshsbwe8JGcbM075YXw:X8vbvA0bduihIDe/qrzIQQ==",
        # Single-character masks. confidence_base 0.95 sits above the 0.85
        # FP-wordlist gate, so they are pinned here and land at ~0.15.
        "0.00000000-0000-0000-0000-000000000000." + "0" * 30 + ":" + "A" * 22 + "==",
        "0.00000000-0000-0000-0000-000000000000." + "x" * 30 + ":" + "A" * 22 + "==",
        "0.00000000-0000-0000-0000-000000000000." + "X" * 30 + ":" + "A" * 22 + "==",
    },
    recommendation=(
        "Revoke this access token in the Bitwarden Secrets Manager web app"
        " (Machine accounts > the account > Access tokens) and issue a new one,"
        " then update every pipeline and host that reads BWS_ACCESS_TOKEN."
        " The token also carries the key that decrypts the machine account's"
        " secrets, so rotate every secret in the projects that machine account"
        " can access, review the event logs for the exposure window, and purge"
        " the token from repository history."
    ),
    tags=["identity", "bitwarden", "secrets-manager", "machine-account"],
)


# ===================================================
# PLANE API TOKEN (2026-09-26)
# ===================================================

# Plane is an open-source project-management tool — issues, cycles, modules,
# pages and work items — run at app.plane.so or self-hosted. A workspace API
# token is the credential for Plane's REST API: it is presented in the
# 'X-API-Key' header and it acts as the member who minted it, across every
# project in the workspace that member can reach.
#
# THE FORMAT IS THE VENDOR'S OWN GENERATOR, not an inference. Plane's APIToken
# model defines generate_token() as literally 'plane_api_' + uuid4().hex, and
# the model's token field takes that function as its default. Python's
# uuid4().hex is exactly 32 lowercase hex characters, so a token is the
# 10-character literal prefix plus [0-9a-f]{32} — 42 characters in total. The
# vendor's API reference shows the same 'plane_api_<token>' form alongside the
# X-API-Key header.
#
# NO ENTROPY GATE, DELIBERATELY. A uuid4 hex body sits at ~4.0 bits per
# character by construction, so any entropy floor would false-negative every
# real token; the 10-character literal prefix carries the precision on its own.
# For the same reason there is no length+entropy bonus.
#
# BOTH GUARDS REFUSE [A-Za-z0-9_-], so a token is never carved out of a longer
# identifier or hex run, and a 33-character body matches nothing rather than
# being truncated to 32. The prefix is exact and lowercase.
#
# Severity high: the token reads and writes issues, comments, cycles, modules,
# labels and attachments for every project the minting member can reach, and
# Plane issues carry whatever the team writes into them.

PLANE_API_TOKEN = SecretPattern(
    id="plane_api_token",
    name="Plane API Token",
    description=(
        "Plane workspace API token — the literal 'plane_api_' prefix followed"
        " by a 32-character lowercase hex uuid4 body, 42 characters in total."
        " Presented in the 'X-API-Key' header against Plane's REST API"
        " (app.plane.so or a self-hosted instance), it acts as the member who"
        " minted it and can read and write issues, comments, cycles, modules"
        " and attachments across that member's projects."
    ),
    provider="plane",
    severity="high",
    # 'plane_api_' + uuid4().hex per Plane's own APIToken model: generate_token()
    # returns exactly that string and is the token field's default, and Python's
    # uuid4().hex is 32 lowercase hex characters. The guards, the confidence tier
    # and the known_test_values are ClassiFinder's own.
    # Source: https://github.com/makeplane/plane/blob/preview/apps/api/plane/db/models/api.py
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>plane_api_[0-9a-f]{32})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # uuid4 hex is ~4.0 bits/char — the 10-char prefix carries the precision
    context_keywords=[
        "plane",
        "plane_api",
        "PLANE_API_TOKEN",
        "api.plane.so",
    ],
    known_test_values={
        # Masks and placeholders that stay inside the [0-9a-f] body charset —
        # how docs and redacted configs render this token. confidence_base 0.95
        # sits above the 0.85 FP-wordlist gate, so they are pinned here and land
        # at ~0.15.
        "plane_api_" + "0" * 32,
        "plane_api_" + "a" * 32,
        "plane_api_" + "f" * 32,
        "plane_api_" + "deadbeef" * 4,
    },
    recommendation=(
        "Revoke this token in Plane under Workspace Settings > API tokens (or"
        " the self-hosted instance's equivalent) and issue a replacement, then"
        " update every service that reads PLANE_API_TOKEN. The token acts as"
        " the member who created it, so review the workspace's projects for"
        " issues, comments, cycles or attachments created or changed during the"
        " exposure window, and purge the token from repository history."
    ),
    tags=["identity", "plane", "project-management", "api"],
)


# ===================================================
# ORY SESSION TOKEN (2026-09-27)
# ===================================================

# Ory (Ory Network, and the self-hosted Ory Kratos identity server) issues a
# session token when a user logs in through an API / native-app flow. The
# token is presented as 'X-Session-Token: <token>' or
# 'Authorization: Bearer <token>' against the /sessions/whoami endpoint and
# every API that trusts an Ory session, so it IS the user's logged-in session.
#
# THE FORMAT IS THE VENDOR'S, END TO END. Ory's token-formats page states
# that session tokens carry the 'ory_st_' prefix. In Ory Kratos
# (Apache-2.0), x/token_prefixes.go defines OrySessionToken = "ory_st_" and
# session/session.go mints the token as that prefix plus
# randx.MustString(32, randx.AlphaNum); ory/x randx defines AlphaNum as
# [a-zA-Z0-9]. Net: 'ory_st_' + exactly 32 alphanumerics, 39 characters. No
# real value is cited or copied; every literal in tests and corpus is
# synthetic.
#
# BOTH GUARDS REFUSE [A-Za-z0-9_-], so a token is never carved out of a
# longer identifier or base64url run (e.g. the 'ory_st_' tail of
# 'factory_st_...'), and a body one character too long matches nothing
# rather than being truncated. The prefix is exact and case-sensitive. The
# sibling Ory prefixes on the same vendor page (ory_lo_ logout, ory_at_ /
# ory_rt_ / ory_ac_ OAuth2, ory_pat_ / ory_apikey_ API keys, ory_wak_) are
# separate formats and are deliberately NOT folded in (ory_at_ / ory_rt_ are
# matched by ory_oauth2_token below).
#
# Severity high: a leaked session token lets its holder act as the logged-in
# user until the session expires or is revoked.

ORY_SESSION_TOKEN = SecretPattern(
    id="ory_session_token",
    name="Ory Session Token",
    description=(
        "Ory session token — the literal 'ory_st_' prefix followed by 32"
        " alphanumerics, 39 characters in total. Issued by Ory Network and"
        " Ory Kratos for API / native-app logins and presented as"
        " X-Session-Token or a Bearer token: whoever holds it is the"
        " logged-in user until the session expires or is revoked."
    ),
    provider="ory",
    severity="high",
    # 'ory_st_' prefix per Ory's token-formats page; the 32-character
    # [A-Za-z0-9] body per Ory Kratos (Apache-2.0) x/token_prefixes.go and
    # session/session.go (randx.MustString(32, randx.AlphaNum)).
    # Guards, confidence and known_test_values are ClassiFinder's own.
    # Source: https://www.ory.com/docs/security-compliance/token-formats
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>ory_st_[A-Za-z0-9]{32})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # 'ory_st_' prefix plus the fixed 32-char body carries the precision
    context_keywords=[
        "ory",
        "kratos",
        "session_token",
        "X-Session-Token",
        "ORY_SESSION_TOKEN",
    ],
    known_test_values={
        # Single-character masks — how docs and redacted configs render this
        # token. confidence_base 0.95 sits above the 0.85 FP-wordlist gate,
        # so they are pinned here and land at ~0.15.
        "ory_st_" + "x" * 32,
        "ory_st_" + "X" * 32,
        "ory_st_" + "0" * 32,
    },
    recommendation=(
        "Revoke this session immediately — via the Ory Console or the admin"
        " API (DELETE /admin/sessions/{id}, or revoke all sessions for the"
        " identity) — so the token stops authenticating. Review the"
        " identity's recent activity for actions taken with the session"
        " during the exposure window, and find where the token leaked: a"
        " session token belongs in client memory or a secure store, never in"
        " logs, source code or shared configs."
    ),
    tags=["identity", "ory", "kratos", "session-token"],
)

# ===================================================
# ORY OAUTH2 ACCESS / REFRESH TOKEN (2026-10-05)
# ===================================================

# Ory Hydra (and Ory Network's OAuth2 service) issues opaque OAuth2 access and
# refresh tokens through fosite's HMAC-SHA strategy. Ory's token-formats page
# lists the 'ory_at_' (access token) and 'ory_rt_' (refresh token) prefixes.
#
# THE BODY IS THE VENDOR'S, END TO END. In Ory Hydra (Apache-2.0),
# fosite/handler/oauth2/strategy_hmacsha_prefixed.go prepends
# fmt.Sprintf("ory_%s_", part) with part "at" / "rt" to the token that
# fosite/token/hmac/hmacsha.go mints as
#   base64url-no-pad(RandomBytes(entropy)) + "." + base64url-no-pad(HMAC)
# where the HMAC is HMAC-SHA512/256 (32 bytes -> exactly 43 characters) and
# Hydra's fositex/config.go pins GetTokenEntropy() to 32 (32 random bytes ->
# exactly 43 characters). Net: prefix + 43 [A-Za-z0-9_-] + '.' + 43
# [A-Za-z0-9_-], 94 characters. No real value is cited or copied; every
# literal in tests and corpus is synthetic.
#
# BOTH GUARDS REFUSE [A-Za-z0-9_-], so a token is never carved out of a
# longer identifier (e.g. the 'ory_at_' tail of 'factory_at_...') and a
# segment one character too long matches nothing. The short-lived
# authorization code ('ory_ac_') is deliberately NOT matched; neither are
# JWT-strategy access tokens, which carry no prefix.
#
# Severity high: an access token authorizes API calls as the user/client
# until it expires; a refresh token mints new access tokens until revoked.

ORY_OAUTH2_TOKEN = SecretPattern(
    id="ory_oauth2_token",
    name="Ory OAuth2 Access / Refresh Token",
    description=(
        "Ory (Hydra / Ory Network) opaque OAuth2 token — the literal 'ory_at_'"
        " (access token) or 'ory_rt_' (refresh token) prefix, then a 43-character"
        " base64url random key, a '.', and a 43-character base64url HMAC"
        " signature. An access token authorizes API calls until it expires; a"
        " refresh token mints new access tokens until it is revoked."
    ),
    provider="ory",
    severity="high",
    # Prefixes per Ory's token-formats page; the 43 '.' 43 base64url body per
    # Ory Hydra (Apache-2.0) fosite/token/hmac/hmacsha.go (32-byte key,
    # HMAC-SHA512/256 signature, RawURLEncoding) with fositex/config.go
    # GetTokenEntropy() = 32. Guards, confidence and test values are ours.
    # Source: https://www.ory.com/docs/security-compliance/token-formats
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>ory_(?:at|rt)_[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # exact prefix plus the fixed 43 '.' 43 layout carries the precision
    context_keywords=[
        "ory",
        "hydra",
        "access_token",
        "refresh_token",
        "Bearer",
        "oauth2",
    ],
    known_test_values={
        # Single-character masks — how docs and redacted configs render these
        # tokens. confidence_base 0.95 sits above the 0.85 FP-wordlist gate,
        # so they are pinned here and land at ~0.15.
        "ory_" + kind + "_" + fill * 43 + "." + fill * 43
        for kind in ("at", "rt")
        for fill in ("x", "X", "0", "A")
    },
    recommendation=(
        "Revoke the token through Ory's OAuth2 revocation endpoint"
        " (POST /oauth2/revoke) or the admin API (revoke the client's or"
        " subject's consent sessions), which also invalidates the refresh-token"
        " chain. Review API activity performed with the token during the"
        " exposure window and find where it leaked: OAuth2 tokens belong in"
        " client memory or a secure store, never in logs, source code or"
        " shared configs."
    ),
    tags=["identity", "ory", "hydra", "oauth2"],
)

# ===================================================
# PERSONA PRODUCTION API KEY — 'persona_production_' + UUID (2026-10-19)
# ===================================================
# Persona (identity verification / KYC) server-side API key for the
# PRODUCTION environment: the literal 'persona_production_' prefix followed
# by a hyphenated hex UUID (8-4-4-4-12), 55 characters in total. Sent as a
# Bearer token to withpersona.com/api/v1.
# - PREFIX, VENDOR-DOCUMENTED: Persona's API-keys page states that sandbox
#   keys begin with 'persona_sandbox_' and production keys with
#   'persona_production_', and that a key whose prefix does not match the
#   environment is rejected with 401.
# - BODY, MEASURED: the vendor shows only 'persona_production_...'. Every
#   public value in a narrow single-prefix measurement was a lowercase-hex
#   UUID; the measured sources are not named because they hold live keys.
#   Upper-case hex is also accepted (a GUID rendered upper-case is the same
#   key), which costs no precision behind a 19-character literal prefix.
# - Sandbox keys ('persona_sandbox_') are deliberately NOT matched here: they
#   only reach sandbox data, and their body was not measured.
#
# Both guards refuse [A-Za-z0-9_-], so a 13th character in the last group
# matches nothing rather than being truncated. Confidence 0.95, no entropy
# gate. Severity critical: a production key reads inquiries, verifications
# and the government-ID / selfie PII they hold.

PERSONA_PRODUCTION_API_KEY = SecretPattern(
    id="persona_production_api_key",
    name="Persona Production API Key",
    description=(
        "Persona (identity verification / KYC) production API key — the literal"
        " 'persona_production_' prefix followed by a hyphenated hex UUID, 55"
        " characters in total. Whoever holds it can read and create inquiries,"
        " verifications and reports, including government-ID and selfie PII."
    ),
    provider="persona",
    severity="critical",
    # Source: https://docs.withpersona.com/api-keys
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>persona_production_"
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # 19-char vendor prefix + fixed UUID shape carry the precision
    context_keywords=[
        "persona",
        "PERSONA_API_KEY",
        "withpersona.com",
        "inquiry",
        "kyc",
    ],
    known_test_values={
        # Single-character masks — how docs and redacted configs render this
        # key. Built by concatenation: no contiguous key literal in source.
        "persona_" + "production_" + "-".join(fill * n for n in (8, 4, 4, 4, 12))
        for fill in ("0", "a", "f", "A", "F")
    },
    recommendation=(
        "Revoke this key in the Persona Dashboard (API > API Keys), create a"
        " replacement and update every service that sends it. Review recent"
        " API logs for inquiries, verifications or reports accessed with it:"
        " the data behind a production key is regulated identity PII."
    ),
    tags=["identity", "persona", "kyc", "pii"],
)

# ===================================================
# ORY NETWORK PROJECT API KEY — 'ory_pat_' (2026-10-19)
# ===================================================
# Ory Network project-level Admin API key: the literal 'ory_pat_' prefix
# followed by exactly 32 alphanumerics, 40 characters in total. Sent as a
# Bearer token to https://<project>.projects.oryapis.com admin endpoints.
# - PREFIX, VENDOR-DOCUMENTED: Ory's token-formats page lists 'ory_pat_' as
#   the Ory Network Admin API key (project API key), able to call the
#   project's admin APIs and change its configuration.
# - WIDTH + ALPHABET, MEASURED: every public value in a narrow single-prefix
#   measurement was 32 [A-Za-z0-9]; the measured sources are not named
#   because they hold live keys.
# - The alternative 'ory_apikey_' prefix and the workspace key 'ory_wak_'
#   (same vendor page) have unmeasured bodies and are deliberately NOT
#   matched here.
#
# Both guards refuse [A-Za-z0-9_-] (the 'ory_pat_' tail of 'factory_pat_...'
# never matches; a 33rd character matches nothing). Confidence 0.95, no
# entropy gate. Severity critical: the key administers every identity,
# session and OAuth2 client in the project.

ORY_NETWORK_API_KEY = SecretPattern(
    id="ory_network_api_key",
    name="Ory Network Project API Key",
    description=(
        "Ory Network project Admin API key — the literal 'ory_pat_' prefix"
        " followed by 32 alphanumerics, 40 characters in total. Calls the"
        " project's admin APIs: identities, sessions, OAuth2 clients and"
        " project configuration."
    ),
    provider="ory",
    severity="critical",
    # Source: https://www.ory.com/docs/security-compliance/token-formats
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>ory_pat_[A-Za-z0-9]{32})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # 'ory_pat_' prefix plus the fixed 32-char body carries the precision
    context_keywords=[
        "ory",
        "ORY_API_KEY",
        "ORY_PROJECT_API_KEY",
        "oryapis.com",
        "kratos",
    ],
    known_test_values={
        # Single-character masks. Built by concatenation.
        "ory_" + "pat_" + fill * 32
        for fill in ("x", "X", "0", "a")
    },
    recommendation=(
        "Delete this API key in the Ory Console (Project settings > API keys)"
        " and create a replacement for the services that need it. Audit the"
        " project's identities, OAuth2 clients and configuration for changes"
        " made during the exposure window."
    ),
    tags=["identity", "ory", "admin-api"],
)


# ===================================================
# RADAR SECRET KEY — 'prj_live_sk_' / 'prj_test_sk_' (2026-11-02)
# ===================================================
# Radar (geofencing / location platform) secret API key: the literal
# 'prj_live_sk_' (live) or 'prj_test_sk_' (test environment) prefix followed
# by exactly 40 lowercase hex characters. Sent bare in the Authorization
# header ('Authorization: prj_live_sk_...', no scheme) to api.radar.io; the
# vendor's API reference marks the endpoints it unlocks "Secret — only safe to
# call server-side": user and geofence CRUD, trip and event history, and
# project configuration.
# - PREFIXES, VENDOR SOURCE: Radar's own API reference prints both secret
#   prefixes in its curl examples ('Authorization: prj_live_sk_...' /
#   'prj_test_sk_...') and names the 'prj_live_pk_' / 'prj_test_pk_'
#   publishable keys as the client-safe counterparts.
# - WIDTH IS MEASURED, NOT VENDOR-DOCUMENTED: narrow 2026-11-02 surveys of
#   public .env files found three distinct live and two distinct test values
#   across five repositories, all exactly 40 lowercase hex, no other width.
#   The measured sources are deliberately not named because they hold live
#   keys.
# - NOT MATCHED: 'prj_live_pk_' / 'prj_test_pk_' publishable keys are
#   client-side by design and not secrets.
#
# One pattern for both environments, following the engine's convention for
# live/test siblings with the same shape (duffel_, shippo_, rzp_). Confidence
# 0.90 (vendor prefix, measured width) — ABOVE the 0.85 FP-wordlist gate on
# purpose, so the literal 'test' inside every 'prj_test_sk_' key is not priced
# below threshold. No entropy gate (a hex body must not inherit the generic
# entropy penalty). Guards refuse [A-Za-z0-9_] on the left and [A-Za-z0-9] on
# the right. Severity high: the live key is full server-side control of the
# project's location data.

RADAR_SECRET_KEY = SecretPattern(
    id="radar_secret_key",
    name="Radar Secret Key",
    description=(
        "Radar secret API key — the literal 'prj_live_sk_' or 'prj_test_sk_'"
        " prefix followed by exactly 40 lowercase hex characters. Sent bare in"
        " the Authorization header to api.radar.io; unlocks the server-side"
        " endpoints (users, geofences, trips, events, project settings)."
        " Publishable 'prj_*_pk_' keys are not matched."
    ),
    provider="radar",
    severity="high",
    # Prefixes per Radar's own API reference ('Authorization: prj_live_sk_...'
    # / 'prj_test_sk_...'; publishable keys are 'prj_*_pk_'); the 40-hex width
    # is measured on public values. Guards, confidence and known_test_values
    # are ClassiFinder's own. Independently authored.
    # Source: https://radar.com/documentation/api
    regex=re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>prj_(?:live|test)_sk_[0-9a-f]{40})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    # Above the 0.85 FP-wordlist gate so 'prj_test_sk_' keys are not sunk for
    # containing the word 'test'.
    confidence_base=0.90,
    entropy_threshold=0.0,  # hex body must not inherit the generic entropy penalty
    context_keywords=[
        "radar",
        "RADAR_SECRET_KEY",
        "RADAR_API_KEY",
        "api.radar.io",
        "radar.com",
        "Authorization",
        "geofence",
    ],
    known_test_values={
        # Single-character masks for both environments. Built by concatenation
        # so no scannable key literal exists in source.
        "prj_" + env + "_sk_" + fill * 40
        for env in ("live", "test")
        for fill in ("0", "a", "f")
    },
    recommendation=(
        "Regenerate the secret key in the Radar dashboard under Settings > API"
        " keys for the affected environment and update every server, job and"
        " integration that sends it. Publishable keys need not change. Review"
        " the project's users, geofences and events for changes you did not"
        " make while the key was exposed."
    ),
    tags=["identity", "radar", "location", "geofencing"],
)


# ---------------------------------------------------------------
# Laravel Sanctum personal access token (2026-11-19)
# ---------------------------------------------------------------
# Laravel Sanctum's HasApiTokens::createToken() returns the plaintext token as
# '<token id>|<plainTextToken>' (PersonalAccessToken::findToken splits on '|').
# generateTokenString() builds plainTextToken as
# sprintf('%s%s%s', config('sanctum.token_prefix', ''), Str::random(40),
# hash('crc32b', $tokenEntropy)): an optional prefix (empty by default), 40
# [A-Za-z0-9] and the 8-lowercase-hex CRC32 of those 40. There is no literal
# vendor prefix, so the anchor is the structure itself: a 1-10 digit id, '|',
# exactly 40 alphanumerics and an 8-char lowercase-hex tail (a random
# alphanumeric 48-char run ends in 8 lowercase hex with probability ~2e-5).
# Not matched, on purpose: legacy pre-3.3 tokens (40 chars, no CRC tail) and
# tokens minted with a custom sanctum.token_prefix. Confidence 0.90
# (structural) keeps it above the 0.85 FP-wordlist gate. No entropy gate.
# Guards refuse [A-Za-z0-9_|] on the left (so the id cannot start mid-number)
# and [A-Za-z0-9_] on the right. Severity high: the token acts as the user
# against the application's Sanctum-guarded API with the token's abilities.

LARAVEL_SANCTUM_PERSONAL_ACCESS_TOKEN = SecretPattern(
    id="laravel_sanctum_personal_access_token",
    name="Laravel Sanctum Personal Access Token",
    description=(
        "Laravel Sanctum personal access token in its plaintext form — the"
        " numeric token id, a '|' separator, 40 alphanumeric characters and an"
        " 8-character lowercase-hex CRC32 checksum of those 40. Sent as"
        " 'Authorization: Bearer <id>|<token>' to a Laravel application's"
        " Sanctum-guarded API routes."
    ),
    provider="laravel",
    severity="high",
    # Format per laravel/sanctum (MIT): HasApiTokens::generateTokenString()
    # (Str::random(40) + hash('crc32b', ...)) and createToken() ('<id>|'
    # prefix); PersonalAccessToken::findToken() splits on '|'. Guards,
    # confidence and known_test_values are ClassiFinder's own. Independently
    # authored; no third-party detector consulted.
    # Source: https://github.com/laravel/sanctum/blob/4.x/src/HasApiTokens.php
    regex=re.compile(
        r"(?<![A-Za-z0-9_|])"
        r"(?P<secret>[0-9]{1,10}\|[A-Za-z0-9]{40}[0-9a-f]{8})"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,  # id|body structure plus checksum tail carries the precision
    context_keywords=[
        "sanctum",
        "laravel",
        "SANCTUM_TOKEN",
        "plainTextToken",
        "personal_access_tokens",
        "Authorization",
        "Bearer",
    ],
    known_test_values={
        # Single-character masks under id 1, with a zeroed tail and with the
        # real CRC32 of the mask. Built by concatenation so no scannable token
        # literal exists in source.
        "1" + "|" + fill * 40 + tail
        for fill, crc in (
            ("a", "c95b8a25"),
            ("x", "c41a71f0"),
            ("X", "27a877e5"),
            ("0", "963fbb8e"),
        )
        for tail in (crc, "0" * 8)
    },
    recommendation=(
        "Delete the token (remove its row from personal_access_tokens, or call"
        " $user->tokens()->where('id', <id>)->delete()) and issue a"
        " replacement with createToken(). Update every client that used it and"
        " review the application's logs for requests made with the token while"
        " it was exposed."
    ),
    tags=["identity", "laravel", "sanctum", "php", "pat"],
)


# ===================================================
# MAPTILER
# ===================================================

MAPTILER_API_KEY = SecretPattern(
    id="maptiler_api_key",
    name="MapTiler API Key",
    description=(
        "MapTiler API key (20 alphanumeric characters) in the key= parameter of a"
        " maptiler.com URL, e.g. https://api.maptiler.com/maps/streets-v2/style.json"
        "?key=.... MapTiler keys are browser-side and usually origin-restricted, but"
        " an unrestricted leaked key lets others bill map loads to the account."
    ),
    provider="maptiler",
    severity="low",
    # The maptiler.com host + key= query parameter anchor the match; the 20-char
    # body matches MapTiler's own public MapLibre demo key, whose
    # 'get_your_own_' marker keeps it from matching.
    # Pattern attribution: Betterleaks MIT (maptiler-api-key-url), secondary
    # Format per https://docs.maptiler.com/guides/developer/credentials/api-key/
    regex=re.compile(
        r"(?<![A-Za-z0-9.-])"
        r"(?:[a-z0-9-]+\.){0,3}maptiler\.com/[^\s\"'<>?#]{0,200}\?"
        r"(?:[^\s\"'<>#&]{0,100}&){0,10}"
        r"key=(?P<secret>[A-Za-z0-9]{20})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,  # host + parameter carry the precision
    context_keywords=["maptiler", "MAPTILER_KEY", "MAPTILER_API_KEY", "maplibre", "style.json"],
    known_test_values={
        # MapTiler's public MapLibre demo key. Concatenated.
        "get_your_own_" + "OpIi9ZULNHzrESv6T2vL",
    }
    | {fill * 20 for fill in ("0", "a", "x", "X")},
    recommendation=(
        "Delete or regenerate the key in the MapTiler Cloud account (Account >"
        " Keys), then restrict the new key to your site's origins (Allowed HTTP"
        " origins) so a copied key cannot be used elsewhere."
    ),
    tags=["identity", "maptiler", "geospatial", "maps", "api-key"],
)


# ===================================================
# LIGHTFIELD API KEY — 'sk_lf_<version>_' (2026-12-10)
# ===================================================
# Lightfield (AI-native CRM) API key: the literal 'sk_lf_' prefix, a single
# version digit and '_', then 64 base64url characters, 72 characters in total
# for the current '0' version. Sent as 'Authorization: Bearer' to
# api.lightfield.app; usually stored as LIGHTFIELD_API_KEY. The vendor docs
# publish the 'sk_lf_' prefix; the 64-character base64url body was measured
# on public samples. The version digit is matched as \d so a future key
# version is still detected. Underscores keep it disjoint from Langfuse's
# hyphenated 'sk-lf-' secret key. Independently authored; no third-party
# detector consulted.

LIGHTFIELD_API_KEY = SecretPattern(
    id="lightfield_api_key",
    name="Lightfield API Key",
    description=(
        "Lightfield CRM API key — the literal 'sk_lf_' prefix, a version digit"
        " and '_', then 64 base64url characters. Grants API access to the"
        " workspace's CRM records (accounts, contacts, opportunities, notes)"
        " within the key's scopes."
    ),
    provider="lightfield",
    severity="critical",
    # Source: https://docs.lightfield.app/using-the-api/leaked-api-key-remediation/
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>sk_lf_\d_[A-Za-z0-9_-]{64})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # 'sk_lf_<digit>_' prefix plus the fixed 64-char body is the anchor
    context_keywords=[
        "lightfield",
        "LIGHTFIELD_API_KEY",
        "api.lightfield.app",
        "bearer",
    ],
    known_test_values={
        # Single-character masks. Built by concatenation so no whole key-shaped
        # literal sits in source.
        "sk_" + "lf_" + "0_" + fill * 64
        for fill in ("x", "X", "0", "a", "A")
    },
    recommendation=(
        "Revoke this key in Lightfield (Settings > API keys) and create a"
        " replacement with only the scopes the integration needs. Review the"
        " workspace's CRM records and API activity for changes made during the"
        " exposure window, and move the key into a secrets manager."
    ),
    tags=["identity", "lightfield", "crm", "api-key"],
)


# ===================================================
# PRIVY — APP SECRET (2026-12-21)
# ===================================================

# Privy (auth and embedded-wallet infrastructure) states in its own security
# implementation checklist that app secrets issued since mid-December 2025
# match privy_app_secret_[A-Za-z0-9]{16,}; older secrets are unprefixed and
# cannot be attributed from the text alone, so they are not matched. The
# vendor sets no upper bound; the 128 cap is ours, and the trailing guard
# means an over-long run matches NOTHING rather than being truncated.
#
# The 17-character literal prefix is self-identifying: no context or entropy
# gate, confidence_base 0.95. Severity critical: the app secret authenticates
# server-side calls for the whole app (users, wallets, policies).

PRIVY_APP_SECRET = SecretPattern(
    id="privy_app_secret",
    name="Privy App Secret",
    description=(
        "Privy app secret — the literal 'privy_app_secret_' prefix followed by"
        " 16 to 128 alphanumeric characters. Paired with the app ID to"
        " authenticate server-side calls to the Privy API (users, embedded"
        " wallets, policies) for the whole app."
    ),
    provider="privy",
    severity="critical",
    # Prefix and alphanumeric 16-char floor per the regex in Privy's own
    # security implementation checklist. The 128 cap and guards are ours.
    # Source: https://docs.privy.io/security/implementation-guide/security-checklist
    regex=re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>privy_app_secret_[A-Za-z0-9]{16,128})"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # 17-char literal prefix carries the precision
    context_keywords=[
        "privy",
        "PRIVY_APP_SECRET",
        "PRIVY_APP_ID",
        "app_secret",
        "appSecret",
        "Authorization",
    ],
    known_test_values={
        # Placeholders and single-character masks. Built by concatenation so
        # no contiguous key-shaped literal sits in source.
        "privy" + "_app_secret_" + "YourPrivyAppSecretHere",
        "privy" + "_app_secret_" + "yourAppSecretHere",
    }
    | {
        "privy" + "_app_secret_" + fill * width
        for fill in ("x", "X", "0", "a")
        for width in (32, 48, 64)
    },
    recommendation=(
        "Rotate this app secret in the Privy dashboard (App settings > Basics >"
        " App secret) and update every server, function or CI secret that uses"
        " it. Review recent server-side API activity, wallet actions and policy"
        " changes for anything unexpected."
    ),
    tags=["identity", "auth", "wallet", "privy"],
)


# ===================================================
# PRIVY — AUTHORIZATION PRIVATE KEY (2026-12-21)
# ===================================================

# Privy authorization keys are P-256 private keys that sign requests to act
# on server-controlled wallets. Privy's own security implementation checklist
# states that authorization private keys generated since January 2025 match
# wallet-auth:[A-Za-z0-9+/]{16,}; older keys use 'wallet-api:' or no prefix
# and are not matched here. Real keys are base64 PKCS#8 (~180+ characters),
# so the floor is raised from the vendor's 16 to 40 to keep documentation
# placeholders and short labels out; the 512 cap is ours. Up to two '=' pads
# are allowed, and the trailing guard means an over-long run matches NOTHING.
#
# confidence_base 0.92 ('wallet-auth:' is distinctive but a plain word pair).
# Severity critical: the key authorizes wallet transactions.

PRIVY_AUTHORIZATION_KEY = SecretPattern(
    id="privy_authorization_key",
    name="Privy Authorization Private Key",
    description=(
        "Privy wallet authorization private key — the literal 'wallet-auth:'"
        " prefix followed by a base64 P-256 private key (40 to 512 base64"
        " characters, optional '=' padding). Signs requests that move funds or"
        " change policies on Privy server wallets."
    ),
    provider="privy",
    severity="critical",
    # Prefix and base64 alphabet per the regex in Privy's own security
    # implementation checklist; 40-char floor (vendor: 16), 512 cap and guards
    # are ours.
    # Source: https://docs.privy.io/security/implementation-guide/security-checklist
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>wallet-auth:[A-Za-z0-9+/]{40,512}={0,2})"
        r"(?![A-Za-z0-9+/=])",
        re.ASCII,
    ),
    confidence_base=0.92,
    entropy_threshold=0.0,  # 'wallet-auth:' prefix + 40-char floor carry the precision
    context_keywords=[
        "privy",
        "PRIVY_AUTHORIZATION_KEY",
        "PRIVY_AUTHORIZATION_PRIVATE_KEY",
        "authorization_private_key",
        "authorizationPrivateKey",
        "authorization_key",
    ],
    known_test_values={
        # Single-character masks. Built by concatenation so no contiguous
        # key-shaped literal sits in source.
        "wallet" + "-auth:" + fill * width
        for fill in ("x", "X", "A", "0")
        for width in (64, 184)
    },
    recommendation=(
        "Remove this authorization key from the key quorum / wallet owner in"
        " the Privy dashboard and register a new P-256 key, then update every"
        " server or signing service that uses it. Review recent wallet"
        " transactions and policy changes signed with the old key."
    ),
    tags=["identity", "wallet", "crypto", "privy"],
)


# ===================================================
# THEAUTH — AGENT TOKEN (2026-12-21)
# ===================================================

# theAuth agent tokens are bearer tokens for AI agents: the 'ta_' prefix
# (legacy 'kv_' still accepted) followed by 43 base64url characters — 32
# random bytes, so the last character is constrained to
# [AEIMQUYcgkosw048]. theAuth publishes this exact scanner regex on its agents
# page: \b(?:ta|kv)_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]\b.
#
# The two-character prefixes are the weak point ('kv_' in particular is a
# common identifier prefix in ML code, e.g. kv_cache_*). Three layers keep
# identifiers out: both-side guards over the full base64url alphabet, the
# exact 46-character width with the constrained final character, and an
# entropy gate at 4.2 bits/char (32 random bytes in base64url essentially
# never fall below ~4.2; snake_case identifiers sit around 3.8-4.0), which
# sinks low-entropy matches below the default threshold. confidence_base
# 0.88 (kept >= 0.85 so a real token that happens to contain 'test' / 'demo'
# is not sunk by the FP wordlist).

THEAUTH_AGENT_TOKEN = SecretPattern(
    id="theauth_agent_token",
    name="theAuth Agent Token",
    description=(
        "theAuth agent token — the 'ta_' prefix (legacy 'kv_') followed by 43"
        " base64url characters encoding 32 random bytes. Bearer token an AI"
        " agent presents to theAuth to obtain delegated access to the"
        " user's connected services."
    ),
    provider="theauth",
    severity="high",
    # Prefixes, base64url body and constrained final character per the
    # scanner regex theAuth publishes on its own agents page. Guards and the
    # entropy gate are ours.
    # Source: https://docs.theauth.dev/agents
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>(?:ta|kv)_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048])"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.88,
    entropy_threshold=4.2,  # sinks snake_case identifiers; real tokens sit >= ~4.2
    context_keywords=[
        "theauth",
        "THEAUTH_TOKEN",
        "THEAUTH_AGENT_TOKEN",
        "THEAUTH_API_KEY",
        "agent_token",
        "Bearer",
    ],
    known_test_values={
        # Single-character masks (these also fail the entropy gate). Built by
        # concatenation so no contiguous key-shaped literal sits in source.
        pfx + "_" + fill * 42 + "A"
        for pfx in ("t" + "a", "k" + "v")
        for fill in ("x", "X", "0", "A")
    },
    recommendation=(
        "Rotate this agent token in the theAuth dashboard (Agents) and update"
        " the agent's configuration with the new token. Review the agent's"
        " recent delegated-access activity for anything unexpected."
    ),
    tags=["identity", "auth", "ai-agent", "theauth"],
)


# ===================================================
# ORY TALOS API KEY (2026-12-25)
# ===================================================
# Ory Talos is Ory's self-hosted API-key service: operators use it to mint keys
# for their own APIs. A generated key is '<prefix>_v1_<identifier>_<checksum>'.
#
# THE FORMAT IS THE VENDOR'S, END TO END (docs page below plus the Apache-2.0
# source, github.com/ory/talos internal/crypto/keys.go):
#   prefix      operator-chosen, 1-16 of [A-Za-z0-9_], default 'ory_ak'
#   identifier  base58 of '<10-digit epoch>:<uuid>' (47 bytes) = always 64 chars
#   checksum    base58 of a 32-byte HMAC-SHA256 = 44 chars, rarely 43 or 42
#
# There is no fixed vendor prefix, so the anchor is the structure: '_v1_', two
# base58 segments of known width, and strict guards. A segment that is one
# character too long matches nothing. Other vendors' '<label>_v1_' keys
# (wandb_v1_, tgp_v1_, dop_v1_) have a single body segment of another width.
#
# Not matched: derived macaroons ('mc_v1_' + base64url), derived JWTs and
# imported keys (arbitrary strings). Talos can also issue PUBLIC keys
# (prefix.public_current) with an operator-chosen prefix and the same shape; the
# regex cannot tell those apart, so the description says so.

ORY_TALOS_API_KEY = SecretPattern(
    id="ory_talos_api_key",
    name="Ory Talos API Key",
    description=(
        "API key issued by an Ory Talos deployment — an operator-chosen prefix"
        " of 1-16 characters (default 'ory_ak'), '_v1_', a 64-character base58"
        " identifier, '_' and a 42-44 character base58 checksum. Authenticates"
        " to whichever API the operator protects with Talos. Talos can also"
        " issue public keys that appear to share this shape, so check the"
        " prefix against the deployment's configuration."
    ),
    provider="ory",
    severity="high",
    # Source: https://www.ory.com/docs/talos/reference/token-format
    regex=re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>[A-Za-z0-9_]{1,16}_v1_"
        r"[1-9A-HJ-NP-Za-km-z]{64}_[1-9A-HJ-NP-Za-km-z]{42,44})"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,  # the two fixed-width base58 segments carry the precision
    context_keywords=[
        "ory",
        "talos",
        "TALOS_API_KEY",
        "ORY_TALOS",
        "ory_ak",
    ],
    known_test_values={
        # Single-character masks under common prefixes. Built by concatenation.
        prefix + "_v" + "1_" + fill * 64 + "_" + fill * 44
        for prefix in ("ory_ak", "prod", "dev", "test")
        for fill in ("x", "X", "1", "A")
    }
    | {
        # The example key printed on the vendor's token-format page.
        "prod_v" + "1_" + "QixobFgVufjZNuoYXKtn78NAqFVroyN5"
        "18nRaK3WD3nxTNufzwJq9sjdrDMrcyP2" + "_" + "3wyBJBd2KxqXK117oqGWZz"
        "JU85Nv7C9vKWj9nVSqbEby"
    },
    recommendation=(
        "Revoke this key through the Ory Talos admin API of the deployment that"
        " issued it, then issue a replacement for the affected client. Review"
        " that API's access logs for use of the key during the exposure window."
    ),
    tags=["identity", "ory", "talos", "api-key"],
)


register(
    ATLASSIAN_API_TOKEN,
    ONEPASSWORD_SECRET_KEY,
    ONEPASSWORD_SERVICE_ACCOUNT_TOKEN,
    HUBSPOT_API_KEY,
    MAPBOX_API_TOKEN,
    MAXMIND_LICENSE_KEY,
    ZENDESK_SECRET_KEY,
    ASANA_PAT,
    HASURA_ADMIN_SECRET,
    JUMPCLOUD_API_KEY,
    CLICKUP_PAT,
    # Batch 8 — vendor-sourced patterns (2026-06-22)
    ONFIDO_API_TOKEN,
    # Batch 12 — vendor-sourced patterns (2026-07-13)
    SALESFORCE_ACCESS_TOKEN,
    ADOBE_OAUTH_CLIENT_SECRET,
    # 2026-07-27 — Zoho OAuth token (vendor sourced, '1000.' + 32/32 lowercase hex)
    ZOHO_OAUTH_TOKEN,
    # 2026-07-27 — Authress service client access key (four-segment structure)
    AUTHRESS_SERVICE_CLIENT_ACCESS_KEY,
    # 2026-08-03 — Unkey root key ('unkey_' + 24 base58) and HubSpot private app token
    UNKEY_ROOT_KEY,
    HUBSPOT_PRIVATE_APP_TOKEN,
    # 2026-08-04 — hCaptcha siteverify secret key (context-gated; 0x+40hex / ES_+32hex)
    HCAPTCHA_SITEVERIFY_SECRET_KEY,
    # 2026-08-24 — age secret key (Bech32, C2SP spec) and the 42 Intra
    # OAuth client secret (anchored on the 's-' discriminator so the
    # public 'u-' application UID can never match).
    AGE_SECRET_KEY,
    INTRA42_CLIENT_SECRET,
    # 2026-09-01 — Login with Amazon OAuth access token ('Atza|' +
    # 345..2043 characters).
    AMAZON_LWA_ACCESS_TOKEN,
    # 2026-09-02 — Login with Amazon OAuth refresh token ('Atzr|' +
    # the same 345..2043 window, per the vendor's explicit "same format"
    # inheritance). Valid indefinitely, so severity is critical where the
    # hour-scale access token is high.
    AMAZON_LWA_REFRESH_TOKEN,
    # 2026-10-26 — Oculus / Meta Quest app access token ('OC|' + app id + '|' + app secret).
    OCULUS_APP_ACCESS_TOKEN,
    # 2026-09-07 — Mapbox SECRET access token, anchored on 'sk.eyJ' so
    # it can never be confused with the public 'pk.' token above, with
    # OpenAI's 'sk-' or with Stripe's 'sk_live_'.
    MAPBOX_SECRET_ACCESS_TOKEN,
    # 2026-09-18 — Bitwarden Secrets Manager access token ('0.' + UUID +
    # '.' + 30 alnum + ':' + 16-byte base64 key; structure per the vendor's
    # own sdk-internal parser). The span covers the encryption-key half.
    BITWARDEN_SECRETS_MANAGER_ACCESS_TOKEN,
    # 2026-09-26 — Plane workspace API token ('plane_api_' + uuid4().hex,
    # straight from the vendor's own generate_token() default). No entropy
    # gate: a uuid4 hex body is ~4.0 bits/char by construction.
    PLANE_API_TOKEN,
    # 2026-09-27 — Ory session token ('ory_st_' + 32 alnum; prefix from the
    # vendor's token-formats page, body from Ory Kratos session.go).
    ORY_SESSION_TOKEN,
    # 2026-10-05 — Ory OAuth2 access / refresh token ('ory_at_' / 'ory_rt_' +
    # 43 base64url '.' 43 base64url; prefixes from the vendor's token-formats
    # page, body from Ory Hydra's fosite HMAC-SHA strategy).
    ORY_OAUTH2_TOKEN,
    # 2026-10-19 — Persona production API key ('persona_production_' + hex UUID;
    # prefix per Persona's own API-keys page, body measured on public samples).
    PERSONA_PRODUCTION_API_KEY,
    # 2026-10-19 — Ory Network project API key ('ory_pat_' + 32 alphanumeric;
    # prefix per Ory's token-formats page, width measured on public samples).
    ORY_NETWORK_API_KEY,
    # 2026-11-02 — Radar secret key ('prj_live_sk_' / 'prj_test_sk_' + 40
    # lowercase hex; prefixes per the vendor's own API reference, width
    # measured; publishable 'prj_*_pk_' keys not matched).
    RADAR_SECRET_KEY,
    # 2026-11-19 — Laravel Sanctum personal access token ('<id>|' + 40
    # alphanumeric + 8 lowercase-hex CRC32; per the vendor's own
    # HasApiTokens::generateTokenString() / createToken()).
    LARAVEL_SANCTUM_PERSONAL_ACCESS_TOKEN,
    # 2026-12-07 — MapTiler API key (20 alphanumeric) in a maptiler.com URL
    # key= parameter; per the vendor's API-key docs.
    MAPTILER_API_KEY,
    # 2026-12-10 — Lightfield CRM API key ('sk_lf_' + version digit + '_' +
    # 64 base64url; prefix per the vendor's own docs, width measured on
    # public samples; disjoint from Langfuse's hyphenated 'sk-lf-').
    LIGHTFIELD_API_KEY,
    # 2026-12-21 — Privy app secret ('privy_app_secret_' + 16-128 alphanumeric;
    # per the regex in the vendor's own security checklist).
    PRIVY_APP_SECRET,
    # 2026-12-21 — Privy authorization private key ('wallet-auth:' + 40-512
    # base64; per the vendor's own security checklist, floor raised from 16).
    PRIVY_AUTHORIZATION_KEY,
    # 2026-12-21 — theAuth agent token ('ta_' / legacy 'kv_' + 43 base64url,
    # constrained last char; per the vendor's own published scanner regex).
    THEAUTH_AGENT_TOKEN,
    # 2026-12-25 — Ory Talos API key ('<prefix>_v1_' + 64 base58 + '_' + 42-44
    # base58; operator-chosen prefix, default 'ory_ak'; per the vendor's own
    # token-format reference and Apache-2.0 source).
    ORY_TALOS_API_KEY,
)
