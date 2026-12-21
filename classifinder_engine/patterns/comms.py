"""
ClassiFinder — Communication & SaaS Patterns

Patterns for Slack, Twilio, SendGrid, Mailgun, Discord, and Telegram credentials.
These are common in agent workflows because agents frequently interact with
messaging platforms and notification services.

Pattern design notes:
- Slack tokens have very reliable prefixes: xoxb- (bot), xoxp- (user), xoxa- (app).
- Slack webhook URLs contain a full URL with known structure.
- Twilio Account SIDs always start with AC and are 34 hex chars.
- SendGrid keys start with SG. prefix -- very distinctive.
- Discord bot tokens are base64-encoded and have a distinctive 3-part dot structure.
"""

import re

from .registry import SecretPattern, register

# ===================================================
# SLACK
# ===================================================

SLACK_BOT_TOKEN = SecretPattern(
    id="slack_bot_token",
    name="Slack Bot Token",
    description=(
        "Slack bot user OAuth token with xoxb- prefix."
        " Grants bot-level access to a Slack workspace."
    ),
    provider="slack",
    severity="critical",
    # Body shape widened 2026-05-22: optional hyphen separator, hyphens in body
    # charset, length range {20,80} (was {24,36}). Captures real BL-observed bot
    # tokens with hyphens in body or lengths >36 chars. Negative lookahead bounds.
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/slack.go) — xoxb- prefix.
    regex=re.compile(
        r"(?P<secret>xoxb-[0-9]{10,13}-[0-9]{10,13}-?[a-zA-Z0-9-]{20,80})"
        r"(?![a-zA-Z0-9-])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=["slack", "bot", "token", "SLACK_BOT_TOKEN", "xoxb"],
    known_test_values=set(),
    recommendation=(
        "Revoke this token in the Slack App management page."
        " Regenerate it under OAuth & Permissions."
    ),
    tags=["comms", "slack", "bot"],
)


SLACK_USER_TOKEN = SecretPattern(
    id="slack_user_token",
    name="Slack User Token",
    description=(
        "Slack user OAuth token with xoxp- or xoxe- prefix."
        " Grants user-level access to a Slack workspace"
        " -- more privileged than bot tokens."
    ),
    provider="slack",
    severity="critical",
    # Vendor-published format — xoxp- (standard) and xoxe- (rotating) per
    # docs.slack.dev/authentication/tokens. Body shape widened 2026-05-21
    # from [a-f0-9]{32} to [a-zA-Z0-9-]{28,34} per Betterleaks empirical
    # observation; the prior hex-only regex would miss tokens with uppercase
    # letters or hyphens (which real tokens contain). The collision with
    # slack_config_refresh_token (also xoxe-) is structural: user tokens
    # have 4 hyphen-separated groups; config-refresh has a single digit
    # followed by 146 chars with no further hyphens. The shapes are
    # mutually exclusive.
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/slack.go)
    regex=re.compile(
        r"(?P<secret>xox[pe]-[0-9]{10,13}-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9-]{28,34})"
        r"(?![a-zA-Z0-9-])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=["slack", "user", "token", "SLACK_USER_TOKEN", "xoxp", "xoxe"],
    known_test_values=set(),
    recommendation=(
        "Revoke this user token immediately."
        " It has the permissions of the user who authorized it,"
        " potentially including access to private channels and DMs."
    ),
    tags=["comms", "slack"],
)


SLACK_WEBHOOK_URL = SecretPattern(
    id="slack_webhook_url",
    name="Slack Incoming Webhook URL",
    description=(
        "Slack incoming webhook URL. Allows posting messages"
        " to a specific channel without authentication."
    ),
    provider="slack",
    severity="high",
    # Expanded 2026-05-22 with three path alternations: services/ (incoming
    # webhooks, original shape), workflows/ (4-segment shape per docs.slack.dev
    # example T123ABC456/AXYZ987TUV/1234567890987/A314159B271828), and triggers/
    # (loose tail match — structure beyond T-id is undocumented).
    # Vendor-published format — hooks.slack.com URL structure per docs.slack.dev.
    regex=re.compile(
        r"(?P<secret>"
        r"https://hooks\.slack\.com/"
        r"(?:"
        r"services/T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[a-zA-Z0-9]{24}"
        r"|workflows/T[A-Z0-9]{8,12}/A[A-Z0-9]{8,12}/[0-9]{10,18}/[a-zA-Z0-9]{12,40}"
        r"|triggers/T[A-Z0-9]{8,12}/[a-zA-Z0-9/]{20,200}"
        r")"
        r")",
        re.ASCII,
    ),
    confidence_base=0.99,
    entropy_threshold=0.0,
    context_keywords=["slack", "webhook", "incoming", "hooks.slack.com"],
    known_test_values=set(),
    recommendation=(
        "Deactivate this webhook in Slack under Apps > Incoming Webhooks."
        " An attacker can post messages to the linked channel."
    ),
    tags=["comms", "slack", "webhook"],
)


# ---------------------------------------------------
# BATCH 4 Part 1.2 — Slack variant expansions (2026-05-21)
# ---------------------------------------------------
# Vendor docs (https://docs.slack.dev/authentication/tokens) confirm all
# prefixes below as current or legacy Slack token types. Body shapes derived
# from Betterleaks MIT cmd/generate/config/rules/slack.go (which contains
# verbatim test tokens for each rule — self-validated 2026-05-21). Exotic
# prefixes (xapp-, xoxe.xoxp-, xoxe-) corroborated by 5+ independent code
# corpus sources including Google's osv-scalibr scanner.

SLACK_APP_TOKEN = SecretPattern(
    id="slack_app_token",
    name="Slack App-Level Token",
    description=(
        "Slack app-level token with xapp- prefix."
        " Used to authenticate Socket Mode connections and apps acting on their own behalf."
    ),
    provider="slack",
    severity="high",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/slack.go) — xapp- prefix.
    # Vendor-confirmed prefix per docs.slack.dev/authentication/tokens.
    regex=re.compile(
        r"(?P<secret>xapp-\d-[A-Z0-9]+-\d+-[a-z0-9]+)",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=["slack", "xapp", "SLACK_APP_TOKEN", "app_token", "socket_mode"],
    known_test_values=set(),
    recommendation=(
        "Revoke this app-level token in the Slack app's Basic Information page"
        " under App-Level Tokens. Regenerate if still needed."
    ),
    tags=["comms", "slack", "app"],
)


SLACK_CONFIG_ACCESS_TOKEN = SecretPattern(
    id="slack_config_access_token",
    name="Slack Configuration Access Token",
    description=(
        "Slack configuration access token with xoxe.xoxp- or xoxe.xoxb- compound prefix."
        " Grants programmatic access to manage Slack app configuration."
    ),
    provider="slack",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/slack.go) — config-access compound prefix.
    # Vendor-confirmed compound prefix per docs.slack.dev/authentication/tokens.
    regex=re.compile(
        r"(?P<secret>xoxe\.xox[bp]-\d-[A-Z0-9]{163,166})",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=[
        "slack", "config", "SLACK_APP_CONFIG_TOKEN", "xoxe.xoxp", "xoxe.xoxb",
    ],
    known_test_values=set(),
    recommendation=(
        "Revoke this configuration access token via the Slack app configuration API."
        " These tokens grant broad access to manage app configuration — treat as critical."
    ),
    tags=["comms", "slack", "config"],
)


SLACK_CONFIG_REFRESH_TOKEN = SecretPattern(
    id="slack_config_refresh_token",
    name="Slack Configuration Refresh Token",
    description=(
        "Slack configuration refresh token with xoxe- prefix (146-char body)."
        " Used to refresh expired configuration access tokens — long-lived credential."
    ),
    provider="slack",
    severity="high",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/slack.go) — xoxe- config-refresh shape.
    # Distinct from xoxe- user-token shape: this rule requires exactly 146 alphanumeric chars after
    # the single-digit version, while user tokens have multiple hyphen-separated groups.
    regex=re.compile(
        r"(?P<secret>xoxe-\d-[A-Z0-9]{146})",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=["slack", "xoxe", "config", "refresh", "SLACK_APP_CONFIG_REFRESH_TOKEN"],
    known_test_values=set(),
    recommendation=(
        "Rotate this configuration refresh token via the Slack app configuration API."
        " Refresh tokens grant persistent ability to mint new access tokens."
    ),
    tags=["comms", "slack", "config"],
)


SLACK_LEGACY_BOT_TOKEN = SecretPattern(
    id="slack_legacy_bot_token",
    name="Slack Legacy Bot Token",
    description=(
        "Legacy Slack bot token (xoxb- with shorter single-number-group shape)."
        " Older bot tokens with a simpler structure than current xoxb- tokens."
    ),
    provider="slack",
    severity="high",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/slack.go) — legacy xoxb- shape.
    # Distinct from current slack_bot_token by structure: legacy has ONE number group, current has TWO.
    # Slack has been progressively rotating these out, but leaked legacy tokens may still exist.
    regex=re.compile(
        r"(?P<secret>xoxb-[0-9]{8,14}-[a-zA-Z0-9]{18,26})"
        r"(?![a-zA-Z0-9])",
        re.ASCII,
    ),
    confidence_base=0.93,
    entropy_threshold=0.0,
    context_keywords=["slack", "xoxb", "bot", "legacy", "SLACK_BOT_TOKEN"],
    known_test_values=set(),
    recommendation=(
        "Revoke this legacy bot token in Slack. The legacy format is deprecated —"
        " regenerate as the current xoxb- format under OAuth & Permissions."
    ),
    tags=["comms", "slack", "bot", "legacy"],
)


SLACK_LEGACY_WORKSPACE_TOKEN = SecretPattern(
    id="slack_legacy_workspace_token",
    name="Slack Legacy Workspace Token",
    description=(
        "Legacy Slack workspace token with xoxa- (access) or xoxr- (refresh) prefix."
        " Deprecated workspace-scoped tokens from the legacy workspace apps program."
    ),
    provider="slack",
    severity="high",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/slack.go) — xoxa-/xoxr- legacy.
    # Loose pattern matching the recognizable head (Betterleaks does not capture full body).
    regex=re.compile(
        r"(?P<secret>xox[ar]-(?:\d-)?[0-9a-zA-Z]{8,48})"
        r"(?![0-9a-zA-Z])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,
    context_keywords=["slack", "xoxa", "xoxr", "workspace", "legacy"],
    known_test_values=set(),
    recommendation=(
        "Revoke this legacy workspace token in Slack. Workspace apps program is"
        " deprecated — migrate to the modern app/bot token model."
    ),
    tags=["comms", "slack", "workspace", "legacy"],
)


SLACK_LEGACY_USER_TOKEN = SecretPattern(
    id="slack_legacy_user_token",
    name="Slack Legacy User/Workspace Token (xoxs-/xoxo-)",
    description=(
        "Legacy Slack token with xoxs- or xoxo- prefix: three numeric ID groups"
        " followed by a hex tail. Deprecated user-scope tokens (xoxs- was issued to"
        " legacy clients/integrations, xoxo- to workspace owners) that may still be live."
    ),
    provider="slack",
    severity="high",
    # Distinct from slack_user_token (xox[pe]-), slack_session_token (xoxc-) and
    # slack_legacy_workspace_token (xox[ar]-): the s/o fourth letter is disjoint.
    # Hex tail floor is 10 — real leaked xoxs-/xoxo- samples carry 10-hex tails.
    # Pattern attribution: Gitleaks MIT (cmd/generate/config/rules/slack.go) — slack-legacy-token xox[os]- shape.
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])(?P<secret>xox[os]-\d{6,14}-\d{6,14}-\d{6,14}-[a-fA-F0-9]{10,64})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.93,
    entropy_threshold=0.0,
    context_keywords=["slack", "xoxs", "xoxo", "legacy", "token", "SLACK_TOKEN"],
    known_test_values={
        "xoxs-" + "-".join(["0" * 12] * 3) + "-" + "0" * 10,
        "xoxo-" + "-".join(["0" * 12] * 3) + "-" + "0" * 10,
        "xoxs-" + "-".join(["1234567890"] * 3) + "-" + "a" * 10,
        "xoxs-" + "-".join(["1234567890"] * 3) + "-" + "0123456789abcdef",
    },
    recommendation=(
        "Revoke this legacy Slack token (auth.revoke or the workspace's app management"
        " page). Legacy xoxs-/xoxo- tokens are deprecated — migrate to a scoped app token."
    ),
    tags=["comms", "slack", "user", "legacy"],
)


SLACK_SESSION_COOKIE = SecretPattern(
    id="slack_session_cookie",
    name="Slack Session Cookie",
    description=(
        "Slack browser/desktop session cookie with xoxd- prefix."
        " Authenticates user sessions in Slack web and desktop clients."
        " High-value credential — full account access."
    ),
    provider="slack",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/slack.go) — xoxd- session cookie.
    # Used by Slack desktop/browser clients to maintain authenticated sessions; if leaked, an attacker
    # gains the same access as the user (including private channels and DMs).
    regex=re.compile(
        r"(?P<secret>xoxd-[\w/\\+-]{100,}={0,2})"
        r"(?:[^\w/+=-]|\Z)",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=["slack", "xoxd", "cookie", "session", "d_cookie"],
    known_test_values=set(),
    recommendation=(
        "Sign out of all Slack sessions in the workspace settings."
        " If this cookie is leaked, an attacker has full account access until session expiry."
    ),
    tags=["comms", "slack", "session", "cookie"],
)


SLACK_SESSION_TOKEN = SecretPattern(
    id="slack_session_token",
    name="Slack Session Token",
    description=(
        "Slack session token with xoxc- prefix."
        " Short-lived companion token paired with session cookies (xoxd-)."
    ),
    provider="slack",
    severity="high",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/slack.go) — xoxc- session token.
    # Companion to xoxd- session cookies; together they authenticate Slack client sessions.
    regex=re.compile(
        r"(?P<secret>xoxc-\d{9,15}-\d{9,15}-\d{9,15}-[a-f0-9]{64})"
        r"\b",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=["slack", "xoxc", "session", "token"],
    known_test_values=set(),
    recommendation=(
        "Sign out of all Slack sessions. Session tokens are short-lived but treat any"
        " leak as a credential rotation event."
    ),
    tags=["comms", "slack", "session"],
)


# ===================================================
# TWILIO
# ===================================================

TWILIO_ACCOUNT_SID = SecretPattern(
    id="twilio_account_sid",
    name="Twilio Account SID",
    description=(
        "Twilio Account SID, 34 characters starting with AC."
        " Not secret alone but often found alongside auth tokens."
    ),
    provider="twilio",
    severity="medium",
    # Vendor-published format — AC prefix is Twilio-documented Account SID format
    regex=re.compile(
        r"(?P<secret>AC[a-f0-9]{32})"
        r"(?![a-f0-9])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=["twilio", "account_sid", "TWILIO_ACCOUNT_SID"],
    known_test_values={
        "ACXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX",
    },
    recommendation=(
        "The Account SID is semi-public, but if found alongside an Auth Token,"
        " both should be rotated in the Twilio Console."
    ),
    tags=["comms", "twilio"],
)


TWILIO_AUTH_TOKEN = SecretPattern(
    id="twilio_auth_token",
    name="Twilio Auth Token",
    description=(
        "Twilio Auth Token, 32-character hex string. Used with Account SID for API authentication."
    ),
    provider="twilio",
    severity="critical",
    # Independently authored — context-gated 32-char hex; Twilio-documented credential
    regex=re.compile(
        r"(?:"
        r"(?:TWILIO_AUTH_TOKEN|twilio.*auth.*token|auth_token)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>[a-f0-9]{32})"
        r"(?![a-f0-9])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.80,
    entropy_threshold=3.0,
    context_keywords=[
        "twilio",
        "auth_token",
        "TWILIO_AUTH_TOKEN",
        "account_sid",
    ],
    known_test_values=set(),
    recommendation=(
        "Rotate this auth token in the Twilio Console under Account > API Credentials."
    ),
    tags=["comms", "twilio"],
)


# ===================================================
# SENDGRID
# ===================================================

SENDGRID_API_KEY = SecretPattern(
    id="sendgrid_api_key",
    name="SendGrid API Key",
    description=(
        "SendGrid API key with SG. prefix. Grants access to send"
        " emails and manage the SendGrid account."
    ),
    provider="sendgrid",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (betterleaks.toml:4230) — SG. vendor prefix
    regex=re.compile(r"(?P<secret>SG\.[a-zA-Z0-9\-_]{22}\.[a-zA-Z0-9\-_]{43})", re.ASCII),
    confidence_base=0.99,  # SG. prefix + structure is extremely distinctive
    entropy_threshold=0.0,
    context_keywords=["sendgrid", "api_key", "SENDGRID_API_KEY", "email"],
    known_test_values=set(),
    recommendation=(
        "Delete and recreate this API key in the SendGrid dashboard"
        " under Settings > API Keys."
        " An attacker can send emails as your domain."
    ),
    tags=["comms", "sendgrid", "email"],
)


# ===================================================
# ONESIGNAL
# ===================================================

ONESIGNAL_REST_API_KEY = SecretPattern(
    id="onesignal_rest_api_key",
    name="OneSignal REST API Key",
    description=(
        "Modern OneSignal REST API key (App API Key) with the os_v2_app_ prefix"
        " followed by 80-140 lowercase alphanumeric characters. Grants server-side"
        " access to send push notifications and manage a OneSignal app."
    ),
    provider="onesignal",
    severity="high",
    # Vendor-published format: OneSignal Keys & IDs docs
    # (https://documentation.onesignal.com/docs/en/keys-and-ids) state the App
    # API Key value "starts with os_v2_app_ and is shown only once". The
    # quick-start API guide shows a 103-char [a-z0-9] body. Prefix-anchored;
    # negative lookahead bounds the upper length, modern os_v2_app_ form.
    # Independently authored from OneSignal vendor docs only (not TruffleHog).
    regex=re.compile(
        r"(?P<secret>os_v2_app_[a-z0-9]{80,140})"
        r"(?![a-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.95,  # os_v2_app_ prefix is distinctive and vendor-anchored
    entropy_threshold=0.0,
    context_keywords=["onesignal", "rest", "api_key", "ONESIGNAL_REST_API_KEY", "os_v2_app"],
    known_test_values={
        "os_v2_app_ujzde8gxd6ncf10epf91dhodzdoc9is0j8ht9lgmxg9edn"
        "581u33xtplpft75v2seh60kvj50ce9uvw53efr4edt2sywb3wk",
    },
    recommendation=(
        "Rotate this key in the OneSignal dashboard under Settings > Keys & IDs."
        " An attacker can send push notifications to all your app's subscribers."
    ),
    tags=["comms", "onesignal", "push", "notifications"],
)


# ===================================================
# MAILGUN
# ===================================================

MAILGUN_API_KEY = SecretPattern(
    id="mailgun_api_key",
    name="Mailgun API Key",
    description=("Mailgun API key with key- prefix followed by a 32-character hex string."),
    provider="mailgun",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (betterleaks.toml:3570) — key- vendor prefix
    regex=re.compile(
        r"(?P<secret>key-[a-f0-9]{32})"
        r"(?![a-f0-9])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=["mailgun", "api_key", "MAILGUN_API_KEY", "email"],
    known_test_values={
        "key-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    },
    recommendation=(
        "Rotate this API key in the Mailgun control panel under Settings > API Security."
    ),
    tags=["comms", "mailgun", "email"],
)


# Batch 4 Part 1.7 — Mailgun additions (2026-05-21)
# Body shapes from Betterleaks MIT cmd/generate/config/rules/mailgun.go.

MAILGUN_PUB_KEY = SecretPattern(
    id="mailgun_pub_key",
    name="Mailgun Public API Key",
    description=(
        "Mailgun public API key with pubkey- prefix (32 hex chars)."
        " Lower-severity than private API keys but still credential-shaped."
    ),
    provider="mailgun",
    severity="low",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/mailgun.go) — pubkey- prefix
    regex=re.compile(
        r"(?P<secret>pubkey-[a-f0-9]{32})"
        r"(?![a-f0-9])",
        re.ASCII,
    ),
    confidence_base=0.93,
    entropy_threshold=0.0,
    context_keywords=["mailgun", "pubkey", "public_key", "MAILGUN_PUB_KEY"],
    known_test_values=set(),
    recommendation=(
        "Mailgun public keys identify the sender domain; they're not strictly secret"
        " but should still be rotated if exposed alongside other credentials."
    ),
    tags=["comms", "mailgun", "email", "public-key"],
)


MAILGUN_SIGNING_KEY = SecretPattern(
    id="mailgun_signing_key",
    name="Mailgun Webhook Signing Key",
    description=(
        "Mailgun webhook signing key (32-8-8 hyphenated hex with mailgun context)."
        " Used to verify webhook authenticity."
    ),
    provider="mailgun",
    severity="high",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/mailgun.go) — signing-key shape.
    # Context-gated (the [a-h] charset is what BL uses; widening to [a-f] would be marginally more
    # strict but matches the practical hex shape).
    regex=re.compile(
        r"(?:"
        r"(?:mailgun.*sign|MAILGUN_SIGNING_KEY|signing_key)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>[a-f0-9]{32}-[a-f0-9]{8}-[a-f0-9]{8})"
        r"(?![a-f0-9\-])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.85,
    entropy_threshold=0.0,
    context_keywords=["mailgun", "signing", "webhook"],
    known_test_values=set(),
    recommendation=(
        "Rotate this signing key in the Mailgun control panel."
        " A compromised signing key allows webhook forgery."
    ),
    tags=["comms", "mailgun", "email", "webhook"],
)


# ===================================================
# DISCORD
# ===================================================

DISCORD_BOT_TOKEN = SecretPattern(
    id="discord_bot_token",
    name="Discord Bot Token",
    description=(
        "Discord bot token. Three base64 segments separated by dots."
        " The first segment decodes to the bot's user ID."
    ),
    provider="discord",
    severity="critical",
    # Format per the official Discord developer reference (Authorization header example):
    #   https://docs.discord.com/developers/reference
    # Bot tokens are 3 base64url segments separated by dots; first segment encodes
    # the bot user ID, prefixed M (legacy) or N (newer-issued bots).
    # Range extensions ({23,27} / {27,40}) added to handle ID-length variance.
    # Independently composed from vendor documentation.
    regex=re.compile(
        r"(?P<secret>[MN][0-9A-Za-z]{23,27}\.[0-9A-Za-z_-]{6}\.[0-9A-Za-z_-]{27,40})"
        r"(?![0-9A-Za-z_\-.])",
        re.ASCII,
    ),
    confidence_base=0.85,
    entropy_threshold=3.0,
    context_keywords=[
        "discord",
        "bot",
        "token",
        "DISCORD_TOKEN",
        "DISCORD_BOT_TOKEN",
    ],
    known_test_values=set(),
    recommendation=(
        "Reset this token immediately in the Discord Developer Portal"
        " under Bot > Reset Token."
        " An attacker with this token has full control of the bot."
    ),
    tags=["comms", "discord", "bot"],
)


# ===================================================
# TELEGRAM
# ===================================================

TELEGRAM_BOT_TOKEN = SecretPattern(
    id="telegram_bot_token",
    name="Telegram Bot Token",
    description=(
        "Telegram Bot API token. Format: numeric bot ID, colon, 35-character alphanumeric string."
    ),
    provider="telegram",
    severity="high",
    # Pattern attribution: secrets-patterns-db CC-BY-4.0 — numeric_id:token Telegram bot format
    regex=re.compile(
        r"(?P<secret>[0-9]{8,10}:[A-Za-z0-9_\-]{35})"
        r"(?![A-Za-z0-9_\-])",
        re.ASCII,
    ),
    confidence_base=0.85,
    entropy_threshold=0.0,
    context_keywords=[
        "telegram",
        "bot",
        "token",
        "TELEGRAM_BOT_TOKEN",
        "TELEGRAM_TOKEN",
    ],
    known_test_values=set(),
    recommendation=(
        "Revoke this token via @BotFather on Telegram using /revoke."
        " Generate a new token with /token."
    ),
    tags=["comms", "telegram", "bot"],
)


# ===================================================
# NEW RELIC
# ===================================================

NEWRELIC_ADMIN_API_KEY = SecretPattern(
    id="newrelic_admin_api_key",
    name="New Relic Admin API Key",
    description=(
        "New Relic admin API key with NRAA- prefix."
        " Grants administrative access to a New Relic account."
    ),
    provider="newrelic",
    severity="critical",
    # Pattern attribution: secrets-patterns-db CC-BY-4.0 (rules-stable.yml:2194) — NRAA- vendor prefix
    regex=re.compile(
        r"(?P<secret>NRAA-[a-f0-9]{27})"
        r"(?![a-f0-9])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=[
        "newrelic",
        "new_relic",
        "NEW_RELIC_API_KEY",
        "nraa",
    ],
    known_test_values=set(),
    recommendation=(
        "Revoke this key in New Relic under API Keys."
        " Generate a new admin key with minimal permissions."
    ),
    tags=["monitoring", "newrelic"],
)


NEWRELIC_INSIGHTS_KEY = SecretPattern(
    id="newrelic_insights_key",
    name="New Relic Insights Insert/Query Key",
    description=(
        "New Relic Insights key with NRI prefix (NRII for insert, NRIQ for query)."
        " Grants access to send or query event data."
    ),
    provider="newrelic",
    severity="high",
    # Pattern attribution: Betterleaks MIT (betterleaks.toml:3720) — NRII-/NRIQ- vendor prefix
    regex=re.compile(
        r"(?P<secret>NRI[IQ]-[A-Za-z0-9\-_]{32})"
        r"(?![A-Za-z0-9\-_])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=[
        "newrelic",
        "new_relic",
        "insights",
        "NEW_RELIC_INSERT_KEY",
        "NEW_RELIC_QUERY_KEY",
    ],
    known_test_values=set(),
    recommendation=(
        "Revoke this key in New Relic under Insights > Manage Data."
        " Generate a new key with appropriate access."
    ),
    tags=["monitoring", "newrelic"],
)


NEWRELIC_USER_API_KEY = SecretPattern(
    id="newrelic_user_api_key",
    name="New Relic User API Key",
    description=(
        "New Relic user API key with NRAK- prefix. Grants access to NerdGraph and REST APIs."
    ),
    provider="newrelic",
    severity="high",
    # Body is MIXED-CASE alphanumeric: real keys are issued uppercase, e.g. the
    # Nosey Parker np.newrelic.3 (Apache-2.0) example; gitleaks (MIT)
    # new-relic-user-api-key is (?i). The NRAK- prefix itself stays uppercase.
    # Pattern attribution: Betterleaks MIT (betterleaks.toml:3742) — NRAK- vendor prefix
    regex=re.compile(
        r"(?P<secret>NRAK-[A-Za-z0-9]{27})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=[
        "newrelic",
        "new_relic",
        "NEW_RELIC_API_KEY",
        "nrak",
    ],
    known_test_values=set(),
    recommendation=("Revoke this key in New Relic under API Keys. Generate a new user API key."),
    tags=["monitoring", "newrelic"],
)


# ===================================================
# NEW RELIC — REST API KEY (2026-10-26)
# ===================================================

# The REST API (v2) key. New Relic support describes these keys as "commonly
# prefixed with NRRA-", and New Relic's own open-source scanner rusty-hog
# (Apache-2.0) defines the body as exactly 42 hex characters
# ((?i)NRRA-[a-f0-9]{42}); Nosey Parker's np.newrelic.7 is identical. New Relic
# no longer issues new REST keys, so every match is a long-lived legacy key.

NEWRELIC_REST_API_KEY = SecretPattern(
    id="newrelic_rest_api_key",
    name="New Relic REST API Key",
    description=(
        "New Relic REST API (v2) key — 'NRRA-' followed by 42 hex characters."
        " Grants read/write access to the account's REST v2 API (applications,"
        " alert policies, deployments). Legacy: New Relic no longer issues them."
    ),
    provider="newrelic",
    severity="high",
    # Format from New Relic's own rusty-hog scanner (Apache-2.0):
    # (?i)NRRA-[a-f0-9]{42}. Guards and confidence are ours.
    # Source: https://github.com/newrelic/rusty-hog
    regex=re.compile(
        r"(?<![A-Za-z0-9])(?P<secret>NRRA-[a-fA-F0-9]{42})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=[
        "newrelic",
        "new_relic",
        "NEW_RELIC_API_KEY",
        "x-api-key",
        "nrra",
    ],
    known_test_values={
        "NRRA-" + "e270623d47659ff6a48ac5bde6bba223bef47c8c26",
        "NRRA-" + "0" * 42,
    },
    recommendation=(
        "Delete this REST API key in New Relic (API keys UI) and move the"
        " integration to a User key (NRAK-) on NerdGraph; REST keys can no"
        " longer be created, so do not plan to rotate in place."
    ),
    tags=["monitoring", "newrelic", "legacy"],
)

NEWRELIC_LICENSE_KEY = SecretPattern(
    id="newrelic_license_key",
    name="New Relic License Key",
    description=(
        "New Relic license key (ingest key) — a six-character lowercase"
        " alphanumeric account/region head, thirty lowercase hex characters,"
        " and the literal uppercase suffix 'NRAL', forty characters in total."
        " This is the credential almost all New Relic data ingest requires:"
        " the APM agents, the infrastructure agent, the OTLP endpoint and the"
        " Log API all send it. Distinct from the NRAK- user key, the NRAA-"
        " admin key and the NRII-/NRIQ- Insights keys, which are prefixed."
    ),
    provider="newrelic",
    severity="medium",
    # THE SUFFIX IS THE ANCHOR, and it is the only anchor there is. A license
    # key carries no vendor prefix — the distinguishing literal sits at the END
    # of the token, which is why the fixed 40-character width has to do the
    # rest of the work. 'NRAL' is matched CASE-SENSITIVELY as uppercase, a
    # deliberate narrowing of the catalog rule's case-insensitive spelling:
    # every published key pairs a lowercase body with an uppercase suffix, so
    # requiring the real casing is free precision. A key whose suffix has been
    # lower-cased would not authenticate against the ingest endpoint anyway, so
    # nothing that is actually a credential is lost.
    #
    # THE HEAD IS [a-z0-9] AND THE BODY IS [a-f0-9] — the two are genuinely
    # different charsets, not a redundant spelling. US-account keys are hex all
    # the way through, but regional keys carry a non-hex region head: the
    # catalog's own example opens 'eu01xx', where 'u' and 'x' are outside the
    # hex alphabet. Narrowing the head to [a-f0-9] would silently miss every
    # EU-region key, and widening the body to [a-z0-9] would cost real
    # precision for keys that are not issued. The head is deliberately left in
    # its general form rather than enumerated as 'eu01xx' | 6 hex, so a
    # newly-opened region is detected rather than silently missed — the same
    # call made for 'hc[a-z]{3}_' in honeycomb_ingest_key.
    #
    # THE BARE 40-CHARACTER HEX LEGACY KEY IS DELIBERATELY NOT SHIPPED. New
    # Relic's own API-keys page still describes a license key as "a
    # 40-character hexadecimal string associated with a New Relic account" —
    # the length is right, but the sentence predates the NRAL suffix. That
    # legacy form has no structural anchor whatsoever: it is indistinguishable
    # from a SHA-1 digest, a git object id or any other 40-hex identifier, and
    # detecting it would require a 'license_key:' context assignment. It
    # belongs to the generic/high-entropy path, not to a provider pattern.
    #
    # NO ENTROPY GATE and confidence_base 0.95, the anchored tier: the token is
    # a fixed-width run in a fixed alphabet, so any floor a placeholder failed
    # would also sink real keys. 0.95 is a floor rather than a preference —
    # below 0.85 the FP-wordlist penalty (-0.40) would silently sink a real key
    # sitting in a 'test' / 'demo' / 'staging' context. Because 0.95 sits above
    # that gate the wordlist never gets a chance to price a masked value down,
    # so the all-same-character masks are registered as known_test_values.
    #
    # SEVERITY medium, matching honeycomb_ingest_key: a license key is
    # write-only. It cannot read telemetry, run NRQL or change account
    # settings — those need the NRAK- user key — so the exposure is
    # unauthorized data injection and ingest-billing abuse, not data theft.
    #
    # Source: Nosey Parker rule np.newrelic.1 (Apache-2.0),
    # crates/noseyparker/data/default/builtin/rules/newrelic.yml
    regex=re.compile(
        r"(?<![0-9A-Za-z_-])"
        r"(?P<secret>[a-z0-9]{6}[a-f0-9]{30}NRAL)"
        r"(?![0-9A-Za-z_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=[
        "newrelic",
        "new_relic",
        "NEW_RELIC_LICENSE_KEY",
        "NEW_RELIC_INGEST_KEY",
        "license_key",
        "licenseKey",
    ],
    known_test_values={
        # Nosey Parker's own documented mask for this rule, and the same value
        # with the other single character a redacted log tends to use. Built by
        # repetition rather than written out: New Relic is a GitHub secret
        # scanning partner, so no contiguous 40-character key-shaped literal is
        # committed to either repository.
        "a" * 36 + "NRAL",
        "0" * 36 + "NRAL",
    },
    recommendation=(
        "Rotate this key from the New Relic API keys page (one.newrelic.com or"
        " one.eu.newrelic.com > Administration > API keys), or via NerdGraph:"
        " create a replacement ingest license key, move your agents, OTLP"
        " exporters and Log API clients onto it, then delete the exposed key."
        " A license key is write-only — it cannot read your telemetry, run"
        " NRQL or change account settings — so the exposure is unauthorized"
        " data injection and ingest-billing abuse rather than data theft, but"
        " rotate it anyway and check your account for anomalous ingest volume."
        " Note that the license key originally created for an account cannot"
        " be deleted; if that is the key exposed, contact New Relic support."
    ),
    tags=["monitoring", "newrelic", "observability", "telemetry"],
)


# ===================================================
# GRAFANA
# ===================================================

GRAFANA_API_KEY = SecretPattern(
    id="grafana_api_key",
    name="Grafana Service Account Token",
    description=(
        "Grafana Cloud service account token with glsa_ prefix."
        " Grants access to Grafana dashboards and data sources."
    ),
    provider="grafana",
    severity="high",
    # Pattern attribution: Betterleaks MIT (betterleaks.toml:3126) — glsa_ vendor prefix
    regex=re.compile(
        r"(?P<secret>glsa_[A-Za-z0-9]{32}_[a-f0-9]{8})"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=[
        "grafana",
        "GRAFANA_API_KEY",
        "grafana_token",
        "glsa",
    ],
    known_test_values=set(),
    recommendation=("Revoke this token in Grafana under Administration > Service Accounts."),
    tags=["monitoring", "grafana"],
)


# ===================================================
# GRAFANA — LEGACY API KEY (2026-10-26)
# ===================================================

# Grafana's pre-service-account API keys are base64 of a small JSON object,
# {"k":"<32 random alphanumerics>","n":"<key name>","id":<org id>}, built by
# pkg/components/apikeygen in Grafana's own source. That makes the first 60
# characters structural: 'eyJrIjoi' is base64 of '{"k":"', the next 44 encode
# the 32-character secret plus its closing quote, and 'LCJuIjoi' at offset 52
# is base64 of ',"n":"'. Anchoring on BOTH literals is what keeps Power BI
# embed tokens out — they also open 'eyJrIjoi', but their "k" is a 36-character
# GUID, so 'LCJuIjoi' never lands at offset 52 (a test pins that).

GRAFANA_LEGACY_API_KEY = SecretPattern(
    id="grafana_legacy_api_key",
    name="Grafana Legacy API Key",
    description=(
        "Grafana legacy API key — base64-encoded JSON carrying a 32-character"
        " random key, the key name and the org ID, always beginning 'eyJrIjoi'."
        " Deprecated in favour of service account tokens (glsa_) but still"
        " accepted by many self-hosted Grafana instances."
    ),
    provider="grafana",
    severity="high",
    # Structure from Grafana's own key generator (apikeygen.go): base64 of
    # {"k":<32 alnum>,"n":<name>,"id":<org>}. Guards and the name-length window
    # are ours.
    # Source: https://github.com/grafana/grafana/blob/main/pkg/components/apikeygen/apikeygen.go
    regex=re.compile(
        r"(?<![A-Za-z0-9+/])"
        r"(?P<secret>eyJrIjoi[A-Za-z0-9+/]{44}LCJuIjoi[A-Za-z0-9+/]{8,400}={0,2})"
        r"(?![A-Za-z0-9+/=])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=[
        "grafana",
        "GRAFANA_API_KEY",
        "grafana_token",
        "api_key",
        "bearer",
    ],
    known_test_values={
        # A widely published sample key (n=adminkey) from Grafana API how-tos.
        "eyJrIjoi" + "Y21sM1JRYjB6RnVYSTNLenRWQkFEaWN2bXI2V202U2IiLCJuIjoiYWRtaW5rZXkiLCJpZCI6MX0=",
    },
    recommendation=(
        "Delete this API key in Grafana (Administration > API keys) and migrate"
        " the integration to a service account token with the narrowest role it"
        " needs."
    ),
    tags=["monitoring", "grafana", "legacy"],
)


# ===================================================
# LINEAR
# ===================================================

LINEAR_API_KEY = SecretPattern(
    id="linear_api_key",
    name="Linear API Key",
    description=(
        "Linear personal API key with lin_api_ prefix."
        " Grants access to Linear project management data."
    ),
    provider="linear",
    severity="high",
    # Pattern attribution: Betterleaks MIT (betterleaks.toml:3438) — lin_api_ vendor prefix
    regex=re.compile(
        r"(?P<secret>lin_api_[A-Za-z0-9]{40})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=[
        "linear",
        "LINEAR_API_KEY",
        "linear_token",
    ],
    known_test_values=set(),
    recommendation=(
        "Revoke this key in Linear under Settings > API. Generate a new personal API key."
    ),
    tags=["saas", "linear", "project-management"],
)


# ===================================================
# NOTION
# ===================================================

NOTION_API_KEY = SecretPattern(
    id="notion_api_key",
    name="Notion Integration Token",
    description=(
        "Notion internal integration token with secret_ prefix."
        " Grants access to Notion pages and databases."
    ),
    provider="notion",
    severity="high",
    # Pattern attribution: secrets-patterns-db (CC-BY-4.0), entry at line 2250.
    #   https://github.com/mazen160/secrets-patterns-db
    # See ATTRIBUTION.md for full license notice.
    regex=re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>secret_[A-Za-z0-9]{43})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=[
        "notion",
        "NOTION_API_KEY",
        "NOTION_TOKEN",
        "notion_secret",
    ],
    known_test_values=set(),
    recommendation=(
        "Revoke this token in Notion under Settings > Integrations."
        " Create a new integration with minimal page access."
    ),
    tags=["saas", "notion"],
)


# ===================================================
# SENTRY
# ===================================================

SENTRY_ORG_TOKEN = SecretPattern(
    id="sentry_org_token",
    name="Sentry Organization Auth Token",
    description=(
        "Sentry organization auth token with sntrys_ prefix."
        " Contains a base64-encoded JWT payload."
        " Grants organization-level access to Sentry."
    ),
    provider="sentry",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (betterleaks.toml:4260) — sntrys_eyJ vendor prefix
    regex=re.compile(
        r"(?P<secret>sntrys_eyJ[A-Za-z0-9+/=_]{80,300})"
        r"(?![A-Za-z0-9+/=_])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=[
        "sentry",
        "SENTRY_AUTH_TOKEN",
        "sentry_token",
        "sntrys",
    ],
    known_test_values=set(),
    recommendation=(
        "Revoke this token at sentry.io under Settings > Auth Tokens."
        " Organization tokens grant broad access — rotate immediately."
    ),
    tags=["monitoring", "sentry"],
)


SENTRY_USER_TOKEN = SecretPattern(
    id="sentry_user_token",
    name="Sentry User Auth Token",
    description=("Sentry user auth token with sntryu_ prefix followed by 64 hex characters."),
    provider="sentry",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (betterleaks.toml:4270) — sntryu_ vendor prefix
    regex=re.compile(
        r"(?P<secret>sntryu_[a-f0-9]{64})"
        r"(?![a-f0-9])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=[
        "sentry",
        "SENTRY_AUTH_TOKEN",
        "sentry_token",
        "sntryu",
    ],
    known_test_values=set(),
    recommendation=("Revoke this token at sentry.io under User Settings > Auth Tokens."),
    tags=["monitoring", "sentry"],
)


# ===================================================
# DATADOG
# ===================================================

DATADOG_API_KEY = SecretPattern(
    id="datadog_api_key",
    name="Datadog API Key",
    description=(
        "Datadog API key, a 32-character hex string."
        " Detected when preceded by Datadog-specific context keywords."
    ),
    provider="datadog",
    severity="high",
    # Pattern attribution: Betterleaks MIT (betterleaks.toml:676) — context-gated 32-char hex
    regex=re.compile(
        r"(?:"
        r"(?:DD_API_KEY|DATADOG_API_KEY|datadog.*api.*key)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>[a-f0-9]{32})"
        r"(?![a-f0-9])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.70,
    entropy_threshold=3.0,
    context_keywords=[
        "datadog",
        "DD_API_KEY",
        "DATADOG_API_KEY",
        "dd_api",
    ],
    known_test_values=set(),
    recommendation=(
        "Revoke this key in Datadog under Organization Settings > API Keys."
        " Generate a new key and update your agents and integrations."
    ),
    tags=["monitoring", "datadog"],
)


DATADOG_APP_KEY = SecretPattern(
    id="datadog_app_key",
    name="Datadog Application Key",
    description=(
        "Datadog application key, a 40-character hex string."
        " Detected when preceded by Datadog-specific context keywords."
    ),
    provider="datadog",
    severity="high",
    # Pattern attribution: secrets-patterns-db CC-BY-4.0 — context-gated 40-char hex
    regex=re.compile(
        r"(?:"
        r"(?:DD_APP_KEY|DATADOG_APP_KEY|datadog.*app.*key)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>[a-f0-9]{40})"
        r"(?![a-f0-9])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.70,
    entropy_threshold=3.0,
    context_keywords=[
        "datadog",
        "DD_APP_KEY",
        "DATADOG_APP_KEY",
        "dd_app",
    ],
    known_test_values=set(),
    recommendation=("Revoke this key in Datadog under Organization Settings > Application Keys."),
    tags=["monitoring", "datadog"],
)

# ===================================================
# DATADOG IDENTIFIABLE APPLICATION KEY — 'ddapp_' + 34 (2026-10-12)
# ===================================================
# Datadog's newer "identifiable" application keys carry a literal 'ddapp_'
# prefix followed by exactly 34 characters, alongside the legacy 40-hex form
# (DATADOG_APP_KEY above, which stays context-gated). Three Datadog-owned
# sources agree on the width: the agent's private-action-runner validator
# ^([a-f0-9]{40}|ddapp_[a-zA-Z0-9]{34})$, the CloudFormation quick-start
# AllowedPattern (same alternation, "support identifiable app keys (ddapp_
# prefix)" in its 4.5.2 changelog) and the agent's log scrubber
# ddapp_[a-zA-Z0-9_]{30}([a-zA-Z0-9_]{4}), which also admits '_' — so the
# body alphabet here is [A-Za-z0-9_].
#
# Guards refuse [A-Za-z0-9_] on both sides so the prefix cannot be carved out
# of a longer identifier and a 35th character matches nothing rather than
# being truncated. The prefix is self-identifying, so no context gate and no
# entropy gate; single-character masks are known_test_values.
#
# Severity high: an application key paired with an API key carries the
# creating user's permissions across the Datadog API.

DATADOG_APP_KEY_DDAPP = SecretPattern(
    id="datadog_app_key_ddapp",
    name="Datadog Application Key (ddapp_ prefixed)",
    description=(
        "Datadog identifiable application key — the literal 'ddapp_' prefix"
        " followed by exactly 34 alphanumeric/underscore characters. Used with"
        " a Datadog API key (DD-APPLICATION-KEY header) to call the Datadog API"
        " with the creating user's permissions."
    ),
    provider="datadog",
    severity="high",
    # Format per Datadog's own agent validator and log scrubber
    # (pkg/util/scrubber/default.go) and CloudFormation AllowedPattern.
    # Source: https://github.com/DataDog/datadog-agent/blob/main/pkg/privateactionrunner/util/keys.go
    regex=re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>ddapp_[A-Za-z0-9_]{34})"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # 'ddapp_' prefix + fixed 34 width carry the precision
    context_keywords=[
        "datadog",
        "DD_APP_KEY",
        "DATADOG_APP_KEY",
        "DD-APPLICATION-KEY",
        "app_key",
        "application_key",
    ],
    known_test_values={
        # Single-character masks — how redacted configs render this key.
        # Built by concatenation so no contiguous key-shaped literal sits in
        # source.
        "dd" + "app_" + fill * 34
        for fill in ("x", "X", "0", "a")
    },
    recommendation=(
        "Revoke this application key in Datadog (Organization Settings >"
        " Application Keys, or Personal Settings > Application Keys) and create"
        " a new one, then update every integration, Terraform provider or CI"
        " secret that uses it. Rotate the paired API key too if it was exposed"
        " alongside, and review the audit trail for unexpected API activity."
    ),
    tags=["monitoring", "datadog"],
)


# ===================================================
# CORALOGIX — TEAM API KEY (2026-12-19)
# ===================================================

# Coralogix team API keys start with 'cxtp_'. The vendor's own CLI (cx-cli,
# src/commands/olly/scheduled_tasks.rs) defines TEAM_KEY_PREFIX = "cxtp_" with
# the comment that personal keys start with 'cxup_' instead. The body alphabet
# and the 20-character floor come from the same vendor's own key-shape
# redaction regex in its e2e harness (tests/e2e/harness.rs):
# \bcx[a-z]{2}_[A-Za-z0-9_-]{20,}. The vendor sets no upper bound; the 64 cap
# is ours, and the trailing guard means an over-long run matches NOTHING
# rather than being truncated.
#
# Guards refuse [A-Za-z0-9_-] on both sides so the prefix cannot be carved out
# of a longer identifier. The five-character prefix is self-identifying, so
# there is no context gate and no entropy gate (confidence_base 0.95). Because
# 0.95 sits above the 0.85 FP-wordlist gate, known placeholders are registered
# as known_test_values instead.
#
# The 'cxup_' personal key is deliberately NOT matched here: it is a separate
# credential with a different remediation path (see coralogix_personal_api_key).
#
# Severity high, not critical: some cxtp_ keys are RUM / "Send-Your-Data"
# ingest keys that are embedded in client apps by design; others are full
# team API keys. A finding cannot tell the two apart.

CORALOGIX_TEAM_API_KEY = SecretPattern(
    id="coralogix_team_api_key",
    name="Coralogix Team API Key",
    description=(
        "Coralogix team API key — the literal 'cxtp_' prefix followed by 20 to"
        " 64 characters of [A-Za-z0-9_-]. Authenticates to Coralogix APIs and"
        " ingest endpoints on behalf of a team: depending on its role preset it"
        " can send logs, metrics and traces (Send-Your-Data / RUM keys) or"
        " read data and manage alerts, dashboards and other team settings."
    ),
    provider="coralogix",
    severity="high",
    # Prefix per the vendor's own CLI constant (TEAM_KEY_PREFIX); charset and
    # 20-char floor per the vendor's own e2e redaction regex. Cap and guards ours.
    # Source: https://github.com/coralogix/cx-cli/blob/master/src/commands/olly/scheduled_tasks.rs#L21-L22
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>cxtp_[A-Za-z0-9_-]{20,64})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # 'cxtp_' prefix + 20-char floor carry the precision
    context_keywords=[
        "coralogix",
        "CORALOGIX_API_KEY",
        "CORALOGIX_PRIVATE_KEY",
        "CX_API_KEY",
        "private_key",
        "send_your_data",
    ],
    known_test_values={
        # Vendor / docs placeholders. Built by concatenation so no contiguous
        # key-shaped literal sits in source. 'cxtp_test', 'cxtp_dummy' and
        # 'cxtp_team_key' are below the 20-character floor and can never
        # match; they are listed so the placeholder set is complete if the
        # floor ever moves.
        "cx" + "tp_" + "YourSendYourDataAPIKey",
        "cx" + "tp_" + "test",
        "cx" + "tp_" + "dummy",
        "cx" + "tp_" + "team_key",
    }
    | {
        # Single-character masks — how redacted configs render this key.
        "cx" + "tp_" + fill * width
        for fill in ("x", "X", "0", "a")
        for width in (30, 32)
    },
    recommendation=(
        "Revoke this key in Coralogix (Settings > API Keys) and create a"
        " replacement with the narrowest role preset that works, then update"
        " every agent, OpenTelemetry exporter, Terraform provider or CI secret"
        " that uses it. If it is a team key with read or admin permissions,"
        " review the team's audit trail for unexpected API activity."
    ),
    tags=["monitoring", "coralogix", "observability"],
)


# ===================================================
# CORALOGIX — PERSONAL API KEY (2026-12-20)
# ===================================================

# Coralogix personal API keys start with 'cxup_'. The vendor's own CLI (cx-cli,
# src/commands/olly/scheduled_tasks.rs) documents next to TEAM_KEY_PREFIX that
# personal keys start with 'cxup_'. The body alphabet and the 20-character
# floor come from the same vendor's own key-shape redaction regex in its e2e
# harness (tests/e2e/harness.rs): \bcx[a-z]{2}_[A-Za-z0-9_-]{20,}, which
# covers both prefixes. The vendor sets no upper bound; the 64 cap is ours
# (same as coralogix_team_api_key), and the trailing guard means an over-long
# run matches NOTHING rather than being truncated.
#
# Guards refuse [A-Za-z0-9_-] on both sides so the prefix cannot be carved out
# of a longer identifier. The five-character prefix is self-identifying, so
# there is no context gate and no entropy gate (confidence_base 0.95). Because
# 0.95 sits above the 0.85 FP-wordlist gate, known placeholders are registered
# as known_test_values instead.
#
# Severity critical: a personal key acts with the full permissions of the
# user who created it (read data, manage alerts, dashboards and settings),
# and unlike some team keys it is never meant to be embedded in client apps.

CORALOGIX_PERSONAL_API_KEY = SecretPattern(
    id="coralogix_personal_api_key",
    name="Coralogix Personal API Key",
    description=(
        "Coralogix personal API key — the literal 'cxup_' prefix followed by 20"
        " to 64 characters of [A-Za-z0-9_-]. Authenticates to Coralogix APIs as"
        " the user who created it, with that user's permissions: reading logs,"
        " metrics and traces and managing alerts, dashboards and team settings."
    ),
    provider="coralogix",
    severity="critical",
    # Prefix per the vendor's own CLI source comment ('Personal keys start with
    # cxup_'); charset and 20-char floor per the vendor's own e2e redaction
    # regex. Cap and guards ours.
    # Source: https://github.com/coralogix/cx-cli/blob/master/src/commands/olly/scheduled_tasks.rs#L21-L22
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>cxup_[A-Za-z0-9_-]{20,64})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # 'cxup_' prefix + 20-char floor carry the precision
    context_keywords=[
        "coralogix",
        "CORALOGIX_API_KEY",
        "CORALOGIX_PERSONAL_KEY",
        "CX_API_KEY",
        "personal_key",
        "api_key",
    ],
    known_test_values={
        # Placeholders. Built by concatenation so no contiguous key-shaped
        # literal sits in source. 'cxup_test', 'cxup_dummy' and
        # 'cxup_personal_key' are below the 20-character floor and can never
        # match; they are listed so the placeholder set is complete if the
        # floor ever moves.
        "cx" + "up_" + "YourPersonalAPIKeyHere",
        "cx" + "up_" + "test",
        "cx" + "up_" + "dummy",
        "cx" + "up_" + "personal_key",
    }
    | {
        # Single-character masks — how redacted configs render this key.
        "cx" + "up_" + fill * width
        for fill in ("x", "X", "0", "a")
        for width in (30, 32)
    },
    recommendation=(
        "Revoke this personal key in Coralogix (Settings > API Keys > Personal"
        " Keys) and create a replacement, then update every script, CLI profile,"
        " Terraform provider or CI secret that uses it. Prefer a team key with a"
        " narrow role preset for automation, and review the audit trail for"
        " unexpected API activity under the key owner's identity."
    ),
    tags=["monitoring", "coralogix", "observability"],
)


# ===================================================
# PAGERDUTY
# ===================================================

PAGERDUTY_API_KEY = SecretPattern(
    id="pagerduty_api_key",
    name="PagerDuty API Key",
    description=(
        "PagerDuty REST API key with u+ prefix and structured format."
        " Detected when PagerDuty context is present."
    ),
    provider="pagerduty",
    severity="high",
    # Pattern attribution: secrets-patterns-db (CC-BY-4.0), entry at line 2338.
    #   https://github.com/mazen160/secrets-patterns-db
    # See ATTRIBUTION.md for full license notice.
    regex=re.compile(
        r"(?:"
        r"(?:PAGERDUTY_API_KEY|pagerduty.*key|pagerduty.*token|pager_duty)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>u\+[a-zA-Z0-9_+\-]{18})"
        r"(?![a-zA-Z0-9_+\-])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.80,
    entropy_threshold=0.0,
    context_keywords=[
        "pagerduty",
        "pager_duty",
        "PAGERDUTY_API_KEY",
        "pd_api",
    ],
    known_test_values=set(),
    recommendation=("Revoke this key in PagerDuty under Integrations > API Access Keys."),
    tags=["monitoring", "pagerduty"],
)


# ===================================================
# FIGMA
# ===================================================

FIGMA_PAT = SecretPattern(
    id="figma_pat",
    name="Figma Personal Access Token",
    description=(
        "Figma personal access token with a distinctive UUID-like structure:"
        " 5-6 digit numeric prefix followed by hyphenated hex segments."
        " Detected when Figma context is present."
    ),
    provider="figma",
    severity="high",
    # Pattern attribution: secrets-patterns-db CC-BY-4.0 (rules-stable.yml:1068) — context-gated numeric+UUID
    regex=re.compile(
        r"(?:"
        r"(?:FIGMA_TOKEN|FIGMA_PAT|FIGMA_API_TOKEN|figma.*token|figma.*key)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>[0-9]{5,6}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.85,
    entropy_threshold=0.0,
    context_keywords=[
        "figma",
        "FIGMA_TOKEN",
        "FIGMA_PAT",
        "figma_api",
    ],
    known_test_values=set(),
    recommendation=(
        "Revoke this token in Figma under Account Settings > Personal Access Tokens."
        " An attacker can read and modify your Figma files."
    ),
    tags=["saas", "figma", "design"],
)


# ===================================================
# AUTH0
# ===================================================

AUTH0_MANAGEMENT_TOKEN = SecretPattern(
    id="auth0_management_token",
    name="Auth0 Management API Token",
    description=(
        "Auth0 Management API token (JWT format) detected by auth0 context."
        " Grants access to manage Auth0 tenants, users, and applications."
    ),
    provider="auth0",
    severity="critical",
    # Independently authored — context-gated JWT (eyJ header); Auth0-documented token format
    regex=re.compile(
        r"(?:"
        r"(?:AUTH0_MANAGEMENT_TOKEN|AUTH0_TOKEN|AUTH0_API_TOKEN|auth0.*token|auth0.*key|auth0.*secret)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>eyJ[A-Za-z0-9_-]{10,500}\.[A-Za-z0-9_-]{10,1000}\.[A-Za-z0-9_-]{10,500})"
        r"(?![A-Za-z0-9_\-.])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.92,
    entropy_threshold=0.0,
    context_keywords=[
        "auth0",
        "AUTH0_TOKEN",
        "AUTH0_MANAGEMENT_TOKEN",
        "auth0_domain",
    ],
    known_test_values=set(),
    recommendation=(
        "Revoke this token in the Auth0 Dashboard under Applications > APIs."
        " Management tokens grant full tenant access — rotate immediately."
    ),
    tags=["auth", "auth0", "identity"],
)


# ===================================================
# DISCORD WEBHOOK
# ===================================================

DISCORD_WEBHOOK_URL = SecretPattern(
    id="discord_webhook_url",
    name="Discord Webhook URL",
    description=(
        "Discord incoming webhook URL. Allows posting messages to a channel"
        " without bot authentication."
    ),
    provider="discord",
    severity="high",
    # Vendor-published format — discord.com/api/webhooks/ URL structure is Discord-documented
    regex=re.compile(
        r"(?P<secret>https://discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_\-]{60,68})"
        r"(?![A-Za-z0-9_\-])",
        re.ASCII,
    ),
    confidence_base=0.99,
    entropy_threshold=0.0,
    context_keywords=["discord", "webhook"],
    known_test_values=set(),
    recommendation=(
        "Delete this webhook in Discord Server Settings > Integrations > Webhooks."
        " An attacker can post messages to the linked channel."
    ),
    tags=["comms", "discord", "webhook"],
)


# ===================================================
# MICROSOFT TEAMS WEBHOOK
# ===================================================

TEAMS_WEBHOOK_URL = SecretPattern(
    id="teams_webhook_url",
    name="Microsoft Teams Incoming Webhook URL",
    description=(
        "Microsoft Teams incoming webhook URL."
        " Allows posting messages and cards to a Teams channel."
    ),
    provider="microsoft",
    severity="high",
    # Vendor-published format — webhook.office.com/webhookb2/ URL structure is Microsoft-documented
    regex=re.compile(
        r"(?P<secret>https://[a-z0-9\-]+\.webhook\.office\.com/webhookb2/"
        r"[a-f0-9\-]{36}@[a-f0-9\-]{36}/IncomingWebhook/[a-f0-9]{32}/[a-f0-9\-]{36})",
        re.ASCII,
    ),
    confidence_base=0.99,
    entropy_threshold=0.0,
    context_keywords=["teams", "webhook", "office", "microsoft"],
    known_test_values=set(),
    recommendation=(
        "Remove this webhook in Microsoft Teams under the channel's Connectors settings."
    ),
    tags=["comms", "teams", "webhook"],
)


# ===================================================
# MATTERMOST
# ===================================================

MATTERMOST_TOKEN = SecretPattern(
    id="mattermost_token",
    name="Mattermost Personal Access Token",
    description=(
        "Mattermost personal access token, a 26-character lowercase alphanumeric string."
        " Detected when preceded by Mattermost-specific context keywords."
    ),
    provider="mattermost",
    severity="high",
    # Pattern attribution: Betterleaks MIT (betterleaks.toml:3620) — context-gated 26-char
    regex=re.compile(
        r"(?:"
        r"(?:MATTERMOST_TOKEN|MATTERMOST_ACCESS_TOKEN|mattermost.*token)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>[a-z0-9]{26})"
        r"(?![a-z0-9])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.75,
    entropy_threshold=3.0,
    context_keywords=["mattermost", "MATTERMOST_TOKEN"],
    known_test_values=set(),
    recommendation=(
        "Revoke this token in Mattermost under"
        " Account Settings > Security > Personal Access Tokens."
    ),
    tags=["comms", "mattermost"],
)


# ===================================================
# INTERCOM
# ===================================================

INTERCOM_ACCESS_TOKEN = SecretPattern(
    id="intercom_access_token",
    name="Intercom Access Token",
    description=(
        "Intercom access token (60 alphanumeric/special chars)."
        " Detected when preceded by Intercom-specific context keywords."
        " Grants access to Intercom customer messaging APIs."
    ),
    provider="intercom",
    severity="high",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/intercom.go) —
    # context-gated 60-char alphanumeric-ext format.
    regex=re.compile(
        r"(?:"
        r"(?:INTERCOM_ACCESS_TOKEN|intercom.*token|intercom.*key|INTERCOM_API_KEY)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>[a-zA-Z0-9=_\-]{60})"
        r"(?![a-zA-Z0-9=_\-])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.75,
    entropy_threshold=3.5,
    context_keywords=["intercom", "INTERCOM_ACCESS_TOKEN", "INTERCOM_API_KEY"],
    known_test_values=set(),
    recommendation=(
        "Revoke this token at app.intercom.com under Settings > Integrations > Access Tokens."
    ),
    tags=["comms", "intercom", "crm"],
)


# ===================================================
# MESSAGEBIRD
# ===================================================

MESSAGEBIRD_API_KEY = SecretPattern(
    id="messagebird_api_key",
    name="MessageBird API Key",
    description=(
        "MessageBird API key, a 25-character lowercase alphanumeric string."
        " Detected when preceded by MessageBird context keywords."
        " Grants access to SMS, voice, and messaging APIs."
    ),
    provider="messagebird",
    severity="high",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/messagebird.go) —
    # context-gated 25-char lowercase alphanumeric format.
    regex=re.compile(
        r"(?:"
        r"(?:MESSAGEBIRD_API_KEY|message[_-]?bird.*key|message[_-]?bird.*token)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>[a-z0-9]{25})"
        r"(?![a-z0-9])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.75,
    entropy_threshold=3.5,
    context_keywords=["messagebird", "MESSAGEBIRD_API_KEY", "bird"],
    known_test_values=set(),
    recommendation=(
        "Revoke this key in the MessageBird Dashboard under Developers > API access keys."
    ),
    tags=["comms", "messagebird", "sms"],
)


# ===================================================
# SENDBIRD
# ===================================================

SENDBIRD_TOKEN = SecretPattern(
    id="sendbird_token",
    name="SendBird Access Token",
    description=(
        "SendBird access token, a 40-character hex string."
        " Detected when preceded by SendBird-specific context keywords."
        " Grants access to SendBird in-app messaging APIs."
    ),
    provider="sendbird",
    severity="high",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/sendbird.go) —
    # context-gated 40-char hex format (sendbird-access-token rule).
    regex=re.compile(
        r"(?:"
        r"(?:SENDBIRD_ACCESS_TOKEN|SENDBIRD_API_TOKEN|sendbird.*token|sendbird.*key)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>[a-f0-9]{40})"
        r"(?![a-f0-9])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.75,
    entropy_threshold=3.5,
    context_keywords=["sendbird", "SENDBIRD_ACCESS_TOKEN", "SENDBIRD_API_TOKEN"],
    known_test_values=set(),
    recommendation=(
        "Revoke this token in the SendBird Dashboard under Settings > API Tokens."
    ),
    tags=["comms", "sendbird", "messaging"],
)


# ===================================================
# FRESHDESK
# ===================================================

FRESHDESK_API_KEY = SecretPattern(
    id="freshdesk_api_key",
    name="Freshdesk API Key",
    description=(
        "Freshdesk API key, a 16-24 character alphanumeric string."
        " Detected when preceded by Freshdesk-specific context keywords."
        " Grants access to Freshdesk customer support APIs."
    ),
    provider="freshdesk",
    severity="high",
    # Independently authored — context-gated 16-24 char alphanumeric per
    # Freshdesk API documentation (https://developers.freshdesk.com/api/#authentication).
    regex=re.compile(
        r"(?:"
        r"(?:FRESHDESK_API_KEY|freshdesk.*key|freshdesk.*token)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>[a-zA-Z0-9]{16,24})"
        r"(?![a-zA-Z0-9])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.75,
    entropy_threshold=3.5,
    context_keywords=["freshdesk", "FRESHDESK_API_KEY", "freshdesk.com"],
    known_test_values=set(),
    recommendation=(
        "Revoke this key at your-domain.freshdesk.com under Profile Settings > API Key."
    ),
    tags=["comms", "freshdesk", "support"],
)


# ===================================================
# MAILCHIMP
# ===================================================

MAILCHIMP_API_KEY = SecretPattern(
    id="mailchimp_api_key",
    name="Mailchimp API Key",
    description=(
        "Mailchimp API key: 32 hex characters followed by a '-usNN' datacenter"
        " suffix (e.g. '-us21'). The datacenter suffix is the distinctive anchor."
        " Grants access to Mailchimp marketing and audience APIs."
    ),
    provider="mailchimp",
    severity="high",
    # Format per Mailchimp Marketing API docs (key = 32 hex + '-' + datacenter id):
    #   https://mailchimp.com/developer/marketing/guides/quick-start/
    # Independently authored from the documented '<hex>-us<dc>' structure.
    regex=re.compile(
        r"(?P<secret>[0-9a-f]{32}-us[0-9]{1,2})(?![0-9A-Za-z])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,
    context_keywords=["mailchimp", "MAILCHIMP_API_KEY", "api_key", "audience"],
    known_test_values=set(),
    recommendation=(
        "Revoke this key in the Mailchimp dashboard under Account > Extras >"
        " API keys, then issue a replacement."
    ),
    tags=["comms", "mailchimp", "email"],
)


# ===================================================
# RESEND
# ===================================================

RESEND_API_KEY = SecretPattern(
    id="resend_api_key",
    name="Resend API Key",
    description=(
        "Resend transactional-email API key with the 're_' prefix followed by"
        " a base62/underscore body. Grants permission to send email and manage"
        " domains via the Resend API."
    ),
    provider="resend",
    severity="high",
    # Format per Resend API reference (keys are prefixed 're_'):
    #   https://resend.com/docs/api-reference/introduction
    # Independently authored from the documented 're_' prefix + token body.
    # The left boundary keeps 're_' inside an identifier ('square_sandbox_...',
    # 'configure_logging_...') from being claimed as a key.
    regex=re.compile(
        r"(?<![A-Za-z0-9_])(?P<secret>re_[A-Za-z0-9_]{20,})(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,
    context_keywords=["resend", "RESEND_API_KEY", "api_key", "email"],
    known_test_values=set(),
    recommendation=(
        "Revoke this key in the Resend dashboard under API Keys and rotate it."
    ),
    tags=["comms", "resend", "email"],
)


# ===================================================
# BREVO (formerly Sendinblue)
# ===================================================

BREVO_API_KEY = SecretPattern(
    id="brevo_api_key",
    name="Brevo API Key",
    description=(
        "Brevo (formerly Sendinblue) API key with the 'xkeysib-' prefix followed"
        " by an 81-character token body. Grants access to Brevo's transactional"
        " email, SMS, and marketing-automation APIs."
    ),
    provider="brevo",
    severity="high",
    # Format per Brevo API docs (keys prefixed 'xkeysib-'):
    #   https://developers.brevo.com/docs/getting-started
    # Independently authored from the documented 'xkeysib-' prefix + token body.
    regex=re.compile(
        r"(?P<secret>xkeysib-[A-Za-z0-9_-]{81})(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.92,
    entropy_threshold=0.0,
    context_keywords=["brevo", "sendinblue", "BREVO_API_KEY", "api_key"],
    known_test_values=set(),
    recommendation=(
        "Revoke this key in the Brevo dashboard under SMTP & API > API Keys."
    ),
    tags=["comms", "brevo", "sendinblue", "email"],
)


# ===================================================
# SENTRY DSN (Batch 8 — 2026-06-22)
# ===================================================

SENTRY_DSN = SecretPattern(
    id="sentry_dsn",
    name="Sentry DSN",
    description=(
        "Sentry Data Source Name (DSN) — a client key embedded in an ingest URL."
        " Contains the public key, organization ingest host, and project ID;"
        " allows submitting (and, with the secret variant, reading) events."
    ),
    provider="sentry",
    severity="high",
    # Source: https://docs.sentry.io/product/sentry-basics/dsn-explainer/
    regex=re.compile(
        r"(?P<secret>https://[0-9a-f]{32}@o\d+\.ingest(?:\.[a-z]{2})?\.sentry\.io/\d+)",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,
    context_keywords=["sentry", "dsn", "SENTRY_DSN", "ingest"],
    known_test_values={
        "https://abcdef0123456789abcdef0123456789@o123456.ingest.us.sentry.io/7891011",
    },
    recommendation=(
        "Rotate this DSN's client key at sentry.io under Settings > Projects >"
        " Client Keys (DSN). A leaked DSN lets attackers spoof or flood events."
    ),
    tags=["monitoring", "sentry", "dsn"],
)


# ===================================================
# TWILIO API KEY (Batch 8 — 2026-06-22)
# ===================================================

TWILIO_API_KEY = SecretPattern(
    id="twilio_api_key",
    name="Twilio API Key SID",
    description=(
        "Twilio API Key SID with the 'SK' prefix followed by 32 hex characters."
        " Paired with an API Key secret to authenticate Twilio REST API calls."
    ),
    provider="twilio",
    severity="high",
    # Vendor-published format — SK prefix is Twilio's documented API Key SID format
    # Source: https://www.twilio.com/docs/iam/api-keys
    regex=re.compile(
        r"(?P<secret>SK[0-9a-f]{32})"
        r"(?![0-9a-f])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,
    context_keywords=["twilio", "TWILIO_API_KEY", "api_key", "api_sid"],
    known_test_values={
        "SK" + "0" * 32,  # synthetic; concatenated so no scannable Twilio SK secret literal exists in source
    },
    recommendation=(
        "Delete this API Key in the Twilio Console under Account > API keys & tokens"
        " and issue a replacement. Rotate the paired API Key secret as well."
    ),
    tags=["comms", "twilio"],
)


# ===================================================
# PLIVO (Batch 12 — 2026-07-13; context-gated)
# ===================================================

PLIVO_AUTH_ID = SecretPattern(
    id="plivo_auth_id",
    name="Plivo Auth ID",
    description=(
        "Plivo Auth ID — a 20-character token that begins with 'MA' (account) or"
        " 'SA' (subaccount) followed by 18 uppercase-alphanumeric characters. A"
        " bare 20-char uppercase token is very FP-prone, so this detector is"
        " context-gated: it only fires when a plivo / auth_id label sits"
        " immediately before the value. Paired with the Auth Token to"
        " authenticate Plivo voice/SMS API calls."
    ),
    provider="plivo",
    severity="high",
    # Source: https://www.plivo.com/docs/sms/api/message (Plivo API auth — the
    # Auth ID begins with 'MA' or 'SA' and is 20 characters); cross-referenced with
    # the gitleaks 'plivo-auth-id' rule. Independently authored — a bare 20-char
    # uppercase token is high-FP, so the regex requires an adjacent plivo /
    # auth_id label. confidence_base 0.60 (context-gated, format-only).
    regex=re.compile(
        r"(?i:PLIVO_AUTH_ID|plivo|auth_id)"
        r"[\s]*[=:\"'\s]+"
        r"(?P<secret>(?:MA|SA)[A-Z0-9]{18})"
        r"(?![A-Z0-9])",
        re.ASCII,
    ),
    confidence_base=0.60,  # context-gated bare token — no distinctive body charset
    entropy_threshold=3.0,
    context_keywords=["plivo", "PLIVO_AUTH_ID", "auth_id"],
    known_test_values={
        # The captured secret is the 20-char Auth ID. Synthetic sequential body,
        # concatenated so no scannable literal exists in source. Down-scores ~0.15.
        "MA" + "ABCDEFGHIJKLMNOPQR",
    },
    recommendation=(
        "Rotate the Auth ID / Auth Token pair in the Plivo console under Account >"
        " Keys & Credentials and update every integration that used them."
    ),
    tags=["comms", "plivo", "telephony"],
)


# ===================================================
# KLAVIYO (Batch — 2026-07-25)
# ===================================================

KLAVIYO_PRIVATE_API_KEY = SecretPattern(
    id="klaviyo_private_api_key",
    name="Klaviyo Private API Key",
    description=(
        "Klaviyo private API key. Private keys carry a 'pk_' prefix followed by a"
        " 34-character lowercase-hex body; multi-account keys insert a 6-character"
        " company-id segment and an underscore before the hex body"
        " (pk_<companyId>_<hex>). The private key grants full server-side access"
        " to a Klaviyo account: read/write profiles, lists, events, and campaigns,"
        " so a leak exposes the entire subscriber database. Distinct from"
        " Stripe's 'pk_live_'/'pk_test_' publishable keys and ClickUp's"
        " 'pk_<numericUserId>_<32 alnum>' tokens — the base form has no internal"
        " underscore and a strict hex charset."
    ),
    provider="klaviyo",
    severity="high",
    # Klaviyo private keys are prefix-anchored on 'pk_' per the vendor auth docs
    # (which document the pk_ prefix + alphanumeric body); the real body is a
    # 34-char lowercase-hex string, with an optional 6-char company-id + '_'
    # segment for multi-account keys. Base form has no internal underscore, so it
    # does not collide with ClickUp (pk_<digits>_<32 alnum>) or Stripe
    # (pk_live_/pk_test_). Independently authored from the vendor documentation.
    # Format per https://developers.klaviyo.com/en/docs/authenticate_
    regex=re.compile(
        r"(?<![0-9A-Za-z])"
        r"(?P<secret>pk_(?:[0-9a-f]{34}|[0-9A-Za-z]{6}_[0-9a-f]{34}))"
        r"(?![0-9A-Za-z])",
        re.ASCII,
    ),
    confidence_base=0.90,  # pk_ + strict 34-hex body is structurally distinctive
    entropy_threshold=0.0,
    context_keywords=["klaviyo", "KLAVIYO_API_KEY", "KLAVIYO_PRIVATE_KEY", "private_key"],
    known_test_values={
        # Synthetic sequential-hex body, concatenated so no scannable literal
        # exists in source. Down-scores to ~0.15.
        "pk_" + "0123456789abcdef0123456789abcdef01",
    },
    recommendation=(
        "Revoke this key in the Klaviyo dashboard under Settings > API Keys, then"
        " generate a replacement and update every server-side integration that"
        " used it. Audit recent API activity for unauthorized profile or list"
        " access."
    ),
    tags=["comms", "klaviyo", "marketing"],
)


# ===================================================
# LOB (2026-07-27)
# ===================================================

LOB_API_KEY = SecretPattern(
    id="lob_api_key",
    name="Lob API Key",
    description=(
        "Lob (lob.com) API key — the credential for the print-and-mail API that"
        " sends physical letters, postcards, and checks. Lob's help centre"
        " states that test API keys are always prefixed with 'test_' and"
        " production keys with 'live_'; the prefix is followed by a"
        " 35-character body, 40 characters in total. A leaked live key can be"
        " used to send real physical mail (and read address and recipient"
        " records) at the account's expense, so severity is high."
        "\n\n"
        "Collision guard. A bare 'live_' prefix is shared with GoCardless"
        " access tokens, which use a 40-character body. Shipping this pattern"
        " ungated would make it a false-positive factory, so — exactly as the"
        " GoCardless pattern does — it is context-gated: the regex only fires"
        " when a Lob key label ('lob' followed by key/token/secret) sits"
        " immediately before the value. The differing body lengths (35 here vs"
        " 40 for GoCardless) keep the two apart even inside a shared context,"
        " and Stripe's keys ('sk_live_', 'pk_live_', 'rk_live_') cannot match"
        " because the secret must begin at the 'live_'/'test_' prefix"
        " immediately after the label separator. Regression tests cover all"
        " three directions."
    ),
    provider="lob",
    severity="high",
    # Independently authored from Lob's own API-keys help article, which states
    # that test API keys are always prefixed with 'test_' and production keys
    # with 'live_'. The 35-character body length and the mandatory 'lob' label
    # gate are our own anti-collision guards against GoCardless's 'live_' +
    # 40-character token and Stripe's 'sk_live_' family. No third-party
    # detector was consulted.
    # Source: https://help.lob.com/account-management/api-keys
    regex=re.compile(
        r"(?<![0-9A-Za-z])"
        r"(?:lob[0-9A-Za-z._-]{0,24}(?:key|token|secret))"
        r"[\s]*[=:\"'\s]+"
        r"(?P<secret>(?:live|test)_[0-9A-Za-z_]{35})"
        r"(?![0-9A-Za-z_])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.85,  # bare live_/test_ prefix — the label gate carries the weight
    entropy_threshold=3.5,
    context_keywords=["lob", "LOB_API_KEY", "lob.com", "postcard", "letter"],
    known_test_values={
        # Synthetic alphabet-sequence body, assembled by concatenation.
        # Down-scores to ~0.15.
        "test_" + "AbCdEfGhIjKlMnOpQrStUvWxYz012345678",
    },
    recommendation=(
        "Roll this key in the Lob dashboard under Settings > API Keys and"
        " update every integration that used it. If it was a live key, review"
        " the account's recent mail pieces and spend for anything unrecognized"
        " — physical mail cannot be recalled once printed."
    ),
    tags=["comms", "lob", "print-mail"],
)


# ===================================================
# CAL.COM (2026-08-08)
# ===================================================

CAL_COM_API_KEY = SecretPattern(
    id="cal_com_api_key",
    name="Cal.com API Key",
    description=(
        "Cal.com API key — the credential for the scheduling platform's REST"
        " API, sent as an 'Authorization: Bearer' header. Live-mode keys are"
        " the literal 'cal_live_' prefix followed by exactly 32 lowercase-hex"
        " characters, 41 characters in total, because Cal.com's generator"
        " hex-encodes 16 random bytes. The key grants full API access to the"
        " account's bookings, event types, availability and attendee records,"
        " so a leak exposes participants' names, email addresses and calendar"
        " contents. Self-hosted instances keep the default 'cal_' prefix, which"
        " is deliberately NOT matched: a bare 'cal_' anchor is a common code"
        " identifier prefix, and a bare 32-character lowercase-hex body is"
        " indistinguishable from an MD5 digest."
    ),
    provider="cal_com",
    severity="high",
    # Two independent vendor facts fix this shape. Prefix: Cal.com's API
    # reference states test-mode keys use 'cal_' and live-mode keys use
    # 'cal_live_', and its generator agrees —
    # packages/trpc/server/routers/viewer/apiKeys/create.handler.ts reads
    # `const apiKeyPrefix = process.env.API_KEY_PREFIX ?? "cal_"` and emits
    # `${apiKeyPrefix}${apiKey}`, while apps/api/v2/src/lib/api-key/index.ts
    # gates on `authString?.startsWith(prefix ?? "cal_")`. Cal.com's hosted
    # deployment sets API_KEY_PREFIX=cal_live_. Body: packages/features/
    # api-keys-legacy/api-keys/lib/apiKeys.ts defines `generateUniqueAPIKey =
    # (apiKey = randomBytes(16).toString("hex")) => [hashAPIKey(apiKey), apiKey]`
    # and Node's hex encoding of 16 bytes is exactly 32 lowercase hex chars, so
    # a live key is 41 characters. A widely-circulated third-party article
    # claims randomBytes(24) / 48 hex; that contradicts the vendor generator and
    # is not shipped. Regex independently authored; the token boundaries are
    # ClassiFinder's own false-positive guard, and TruffleHog (AGPL-3.0) was
    # neither read nor consulted.
    # Format per https://cal.com/docs/api-reference/v2/introduction
    regex=re.compile(
        r"(?<![0-9A-Za-z])"
        r"(?P<secret>cal_live_[0-9a-f]{32})"
        r"(?![0-9A-Za-z])",
        re.ASCII,
    ),
    confidence_base=0.95,  # 9-character literal anchor + strict fixed-length hex body
    entropy_threshold=0.0,
    context_keywords=[
        "cal.com",
        "calcom",
        "CAL_API_KEY",
        "CALCOM_API_KEY",
        "booking",
        "event-types",
    ],
    known_test_values={
        # Synthetic sequential-hex body, assembled by concatenation so no
        # scannable literal exists in source. Down-scores to ~0.15.
        "cal_live_" + "0123456789abcdef0123456789abcdef",
    },
    recommendation=(
        "Revoke this key in Cal.com under Settings > Developer > API Keys, issue"
        " a replacement, and update every integration that used it. Audit recent"
        " bookings for unauthorized creation, rescheduling or cancellation — the"
        " key also reads attendee names and email addresses."
    ),
    tags=["comms", "cal-com", "scheduling"],
)


# ===================================================
# ROLLBAR (2026-08-12 — context-gated, prefix-less)
# ===================================================

ROLLBAR_PROJECT_ACCESS_TOKEN = SecretPattern(
    id="rollbar_project_access_token",
    name="Rollbar Project Access Token",
    description=(
        "Rollbar project access token — a 32-character lowercase-hex string"
        " (128 bits) used to authenticate against the Rollbar item-ingest and"
        " project APIs. The value carries no prefix of any kind, so a bare"
        " token is indistinguishable from an MD5 digest; this detector is"
        " therefore context-gated and only fires when a Rollbar-qualified label"
        " sits immediately before the value — a ROLLBAR_* env var, a"
        " 'rollbar' identifier within 40 characters of an access-token key"
        " (e.g. rollbar.init({accessToken: ...})), or a literal"
        " post_server_item / post_client_item scope name. A bare 'access_token'"
        " label alone deliberately does NOT match: it is generic across every"
        " OAuth implementation. Server (post_server_item) and client"
        " (post_client_item) tokens are NOT distinguishable by shape — both are"
        " bare 32-hex — and a post_client_item token is a write-only telemetry"
        " token that ships publicly in browser bundles by design, which is why"
        " this is rated high rather than critical. Covers the 128-bit token"
        " form only; Rollbar's newer 512-bit V2 tokens are not matched, and the"
        " trailing hex guard makes a longer token miss cleanly rather than"
        " partially match."
    ),
    provider="rollbar",
    severity="high",
    # The 32-lowercase-hex width comes from Rollbar's OWN sources, not from a
    # third-party detector catalog: the vendor's Terraform provider documents a
    # concrete import example `<project_id>/<32-hex access_token>`, and that
    # provider's client/project_access_token_test.go carries eight distinct
    # fixtures that are all exactly 32 lowercase hex characters.
    # docs.rollbar.com/docs/access-tokens corroborates the 128-bit width and the
    # read / write / post_server_item / post_client_item scopes.
    # There is deliberately NO `post_server_item_` value prefix: every official
    # Rollbar SDK uses the ALL-CAPS string POST_SERVER_ITEM_ACCESS_TOKEN as a
    # fill-me-in placeholder for the token's VALUE, and the one repo that reads
    # it as a prefix (rollbar-js-wizard) misread that placeholder. Shipping such
    # a prefix would miss 100% of real tokens — see ATTRIBUTION.md.
    # The `(?i:...)` scope is load-bearing: a global re.IGNORECASE would widen
    # the body to uppercase hex, which is a common checksum rendering and pure
    # false-positive surface. Rollbar tokens are lowercase hex only.
    # Format per docs.rollbar.com/docs/access-tokens and the vendor's own
    # terraform-provider-rollbar fixtures (URLs in ATTRIBUTION.md).
    regex=re.compile(
        r"(?i:"
        r"rollbar[^\n]{0,40}?access[_-]?token"
        r"|post[_-]?(?:server|client)[_-]?item[_-]?access[_-]?token"
        r")"
        r"[\"'\s]*[=:][\"'\s]*"
        r"(?P<secret>[a-f0-9]{32})"
        r"(?![a-fA-F0-9])",
        re.ASCII,
    ),
    confidence_base=0.60,  # format-only — the value has no distinctive prefix
    entropy_threshold=3.0,  # penalize low-entropy 32-hex placeholders
    context_keywords=[
        "rollbar",
        "ROLLBAR_ACCESS_TOKEN",
        "post_server_item",
        "post_client_item",
        "rollbar.com",
        "api.rollbar.com",
    ],
    known_test_values={
        # Synthetic, sequential hex — not a live token.
        "0123456789abcdef" "0123456789abcdef",
    },
    recommendation=(
        "Rotate this token in the Rollbar dashboard under Settings > Project"
        " Access Tokens (disable the old one, then create a replacement)."
        " Check the token's scopes first: a post_client_item token is"
        " write-only telemetry ingest and is expected to be public, whereas a"
        " post_server_item, read or write token exposes your project's error"
        " data and configuration and should be treated as compromised."
    ),
    tags=["monitoring", "rollbar", "observability"],
)


# ===================================================
# HONEYCOMB
# ===================================================

HONEYCOMB_INGEST_KEY = SecretPattern(
    id="honeycomb_ingest_key",
    name="Honeycomb Ingest Key",
    description=(
        "Honeycomb ingest key — 'hc' + a one-letter region + a two-letter keytype"
        " + '_' + a 58-character lowercase-alphanumeric body, 64 characters total."
        " The body is the 26-character key ID concatenated with the 32-character"
        " secret and no separator, which is the exact string sent in the"
        " X-Honeycomb-Team header. Grants write access to telemetry ingest for the"
        " environment the key belongs to (events, traces, logs and metrics)."
    ),
    provider="honeycomb",
    severity="medium",
    # The 58-character body is the whole precision story and must not be relaxed.
    # A Honeycomb ingest key ID on its own is 'hc<region><keytype>_' + 26
    # characters and is a PUBLIC identifier, not a credential; only the ID
    # concatenated with the 32-character secret (26 + 32 = 58) authenticates.
    # A looser body bound would report the key ID as a leak.
    #
    # The charset is lowercase-only per the vendor regex — deliberately not
    # widened to [A-Za-z0-9], which would trade real precision for keys that do
    # not exist. There is no entropy_threshold: the body is fixed-width
    # lowercase alphanumeric, so an entropy gate could only sink legitimate keys.
    #
    # 'hc[a-z]{3}_' is kept in the vendor's own general form rather than being
    # narrowed to the documented keytypes (hcaik_/hcxik_/hcxlk_/hcxmk_), so a
    # newly-issued region or keytype is detected rather than silently missed;
    # the fixed 58-character body carries the precision instead. Refinery's
    # 'hc[a-z][a-z]{2}' is a redundant spelling of the same thing.
    #
    # The other two alternands in the vendor regex — 32 lowercase hex ("classic"
    # keys) and 20-23 alphanumerics (new-style keys) — are unanchorable generics
    # and are deliberately NOT shipped: either would be a false-positive cannon.
    #
    # Source: https://github.com/honeycombio/refinery/blob/main/config/validate.go
    regex=re.compile(
        r"(?<![0-9A-Za-z_-])"
        r"(?P<secret>hc[a-z]{3}_[a-z0-9]{58})"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=[
        "honeycomb",
        "HONEYCOMB_API_KEY",
        "HONEYCOMB_INGEST_KEY",
        "X-Honeycomb-Team",
        "api.honeycomb.io",
        "otlp",
    ],
    known_test_values={
        # Printed verbatim in Honeycomb's own API reference for
        # POST /2/keys (docs.honeycomb.io/api/key-management/createapikey):
        # a 26-digit key ID joined to a 32-digit secret.
        "hcxik_" "12345678901234567890123456" "12345678901234567890123456789012",
    },
    recommendation=(
        "Revoke this key in the Honeycomb UI under Environment Settings > API"
        " Keys (or via the Keys API) and issue a replacement. An ingest key is"
        " write-only — it cannot read your telemetry — so the exposure is"
        " unauthorized data injection and quota abuse rather than data theft,"
        " but rotate it anyway and check ingest volume for anomalies."
    ),
    tags=["monitoring", "honeycomb", "observability", "telemetry"],
)


# ===================================================
# GC NOTIFY (Government of Canada Notification service)
# ===================================================

GC_NOTIFY_API_KEY = SecretPattern(
    id="gc_notify_api_key",
    name="GC Notify API Key",
    description=(
        "GC Notify (Government of Canada Notification service) API key, sent in"
        " the Authorization header as `ApiKey-v1 <key>`. Shaped"
        " gcntfy-<key name>-<service id UUID>-<secret UUID>. Grants"
        " send-on-behalf-of authority for a Government of Canada service's"
        " email and SMS notifications."
    ),
    provider="gc_notify",
    severity="high",
    # Four parts: the literal `gcntfy` prefix, a user-chosen key name, and a
    # fixed 73-character tail of two canonical hyphenated UUIDs (8-4-4-4-12)
    # -- the issuing service_id and the secret -- joined by a hyphen.
    #
    # Anchored RIGHT on BOTH trailing UUIDs, not one. The user-chosen name
    # segment may itself contain hyphens, so a greedy name plus a single
    # trailing UUID lets the name swallow the service_id and admits any
    # `gcntfy-<anything>-<uuid>` string. Requiring both UUIDs plus the
    # `gcntfy-` prefix makes this prefix-anchored AND structural. The name
    # segment uses a lazy {1,64}? bound so the hyphen-tolerant charset cannot
    # run away; backtracking still finds the split when the name has hyphens.
    #
    # No entropy gate: `gcntfy-` is a literal vendor prefix and both UUIDs are
    # fixed-width, so an entropy floor could only sink legitimate keys.
    # confidence_base 0.95 is also deliberate rather than cosmetic -- the
    # vendor's own published example names the key `my_test_key`, and at any
    # base below 0.85 the FP-wordlist penalty (-0.40) would sink every
    # real-world key whose owner named it `*test*`, `*demo*` or `*staging*`.
    #
    # Scope is the Canadian `gcntfy-` variant only. The upstream UK GOV.UK
    # Notify format is a bare `<name>-<uuid>-<uuid>` with no prefix and is not
    # anchorable; widening to cover it would be a false-positive cannon.
    # Source: https://documentation.notification.canada.ca/en/start.html --
    #   GC Notify's own "Get started" page documents the key as
    #   "{prefix}-{key_name}-{iss-uuid}-{secret-key-uuid}"; charset of the name
    #   segment per cds-snc/sanitize-pii src/patterns.ts, detector
    #   `api_key_gc_notify` (the vendor's own PII sanitizer).
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>gcntfy-[A-Za-z0-9_-]{1,64}?-"
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}-"
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=[
        "gc notify",
        "gcnotify",
        "gcntfy",
        "notification.canada.ca",
        "GC_NOTIFY_API_KEY",
        "NOTIFY_API_KEY",
        "ApiKey-v1",
    ],
    known_test_values={
        # Printed verbatim on GC Notify's own "Get started" page as the
        # Authorization-header example. Assembled by concatenation so no whole
        # key-shaped literal is written as a single string in this file.
        "gcntfy-" "my_test_key" "-26785a09-ab16-4eb0-8407-a37497a57506"
        "-3d844edf-8d35-48ac-975b-e847b4f122b0",
    },
    recommendation=(
        "Revoke this key immediately in the GC Notify service dashboard under"
        " API integration > API keys, and issue a replacement. The embedded"
        " service_id identifies the affected service, so treat the key as"
        " having allowed anyone to send email or SMS in that service's name;"
        " review the service's notification history for messages you did not"
        " send."
    ),
    tags=["comms", "gc-notify", "government", "notifications", "canada"],
)


# ===================================================
# ABLY
# ===================================================

# An Ably API key is a PREFIXLESS three-part composite. Ably's own auth
# documentation states the format verbatim -- "[public app ID].[public key
# ID]:[API key secret]" -- and renders a concrete example with each segment
# labelled. The whole string is the credential: it is what a client passes as
# `key` to Ably.Realtime / Ably.Rest and what is sent as HTTP basic auth
# (app_id.key_id as the user, the secret as the password), so reporting only
# the secret half would under-report the leak.
#
# The anchor is the SECRET segment, and it is a derived constant rather than a
# width measured from one sample. The secret is unpadded base64url and decodes
# to exactly 32 bytes -- a 256-bit key. 43 is the unique unpadded-base64url
# length for 32 bytes (31 bytes -> 42 characters, 33 bytes -> 44), so {43} is a
# property of the key size, not an extrapolation. Its charset was verified
# programmatically as strictly [A-Za-z0-9_-].
#
# The two PUBLIC segments are deliberately LOOSE {4,10} ranges. Their widths
# are attested at a single observation (6 and 6) and Ably publishes no bound,
# so pinning them would be inventing a format. Nothing here is invented: the
# loose halves carry no precision, and all of it comes from the secret.
#
# Boundary guards are load-bearing, and the left one deliberately excludes '.'
# as well as the key charset:
#   - Left `(?<![A-Za-z0-9_.-])` means the pattern cannot bite the trailing two
#     segments of a longer dotted path. Without the '.', a Gradle coordinate or
#     a dotted config key followed by a 43-character base64url value would be
#     reportable as a credential; a real key has exactly one dot and is always
#     preceded by whitespace, '=', a quote, '/' or '@'.
#   - Right `(?![A-Za-z0-9_=-])` stops the secret from being the leading run of
#     a longer token, and carries '=' because a 43-character base64url run
#     FOLLOWED by '=' is padded base64 of 32 bytes -- a digest, not an Ably
#     secret, which is always unpadded.
#
# The mixed-case lookaheads are the placeholder defence and are close to free:
# a random 43-character base64url string contains no lowercase (or no
# uppercase) with probability ~2e-10, while every plausible mask -- 43 'X's,
# 43 'x's, a lowercase hex run -- fails one of them. This matters because
# confidence_base 0.90 sits above the 0.85 FP-wordlist gate (scanner.py:197),
# so the wordlist never gets a chance to price masked values down.
#
# Measured before shipping, not assumed: this exact shape produced exactly one
# match -- the true positive -- across 2785 files / 53.9 MB of real Ably-owned
# and Ably-Labs code including minified JS, and zero matches across all 143
# files of the benign, adversarial and known-secrets corpora. A loose
# `x.y:z` with no width anchor collided on real strings in that same corpus
# ('ably.chat:chat-extensions-compose', 'google.firebase:firebase-messaging-
# ktx', 'Format.msgpack:i.Format.json', 'this.data:d.isBuffer'), which is why
# the {43} anchor is load-bearing and must not be relaxed.

ABLY_API_KEY = SecretPattern(
    id="ably_api_key",
    name="Ably API Key",
    description=(
        "Ably API key — the prefixless composite `[app ID].[key ID]:[secret]`,"
        " where the secret is 43 unpadded base64url characters (a 256-bit key)."
        " Presented whole as the `key` option to the Ably Realtime/REST client"
        " or as HTTP basic auth, and grants every capability the key was issued"
        " with: publishing to and subscribing on channels, presence, history,"
        " push admin, and — for a key with the `privileged-headers` or channel"
        " metadata capabilities — reading other clients' channel state."
    ),
    provider="ably",
    severity="high",
    # Composite structure per Ably's own authentication documentation, which
    # states the format verbatim and renders a labelled example. The 43-character
    # secret width is derived from that example decoding to exactly 32 bytes
    # (unpadded base64url), not copied. Boundary guards, the mixed-case
    # lookaheads, the loose public segments, the confidence and the
    # known_test_values are ClassiFinder's own.
    # Source: https://ably.com/docs/auth
    regex=re.compile(
        r"(?<![A-Za-z0-9_.-])"
        r"(?P<secret>[A-Za-z0-9_-]{4,10}\.[A-Za-z0-9_-]{4,10}:"
        r"(?=[A-Za-z0-9_-]{0,42}[a-z])"
        r"(?=[A-Za-z0-9_-]{0,42}[A-Z])"
        r"[A-Za-z0-9_-]{43})"
        r"(?![A-Za-z0-9_=-])",
        re.ASCII,
    ),
    # Structural tier, not the prefix-anchored 0.95 tier: there is no literal
    # prefix to anchor on, only the composite shape. 0.90 is also a floor rather
    # than a preference — below 0.85 the FP-wordlist penalty (-0.40) would sink
    # real keys that merely sit in a *test* / *demo* / *staging* context, and
    # Ably keys are routinely issued per-environment.
    confidence_base=0.90,
    # Deliberately 0.0: the secret is a fixed-width random 256-bit value, so any
    # entropy floor a placeholder failed would also fail real keys. The
    # mixed-case lookaheads do the placeholder filtering instead.
    entropy_threshold=0.0,
    context_keywords=[
        "ably",
        "ABLY_API_KEY",
        "ably_key",
        "Ably.Realtime",
        "Ably.Rest",
        "ably.io",
    ],
    known_test_values={
        # The single key literal Ably publishes in its own auth documentation —
        # the most-copied value of this shape. Assembled by concatenation so no
        # contiguous full-shape literal exists in this repository. Down-scores
        # to ~0.15.
        "I2E_JQ" + "." + "OqUdfg" + ":" + "EVKVTCBlzLBPYJiCZTsIW_pqylJ9WVRB5K9P19Ap1y0",
    },
    recommendation=(
        "Revoke this key in the Ably dashboard under your app's API Keys tab and"
        " issue a replacement with the narrowest capabilities and channel scope"
        " the client actually needs. Update every place the whole"
        " `appID.keyID:secret` string is configured — server env vars, CI"
        " secrets, and any Ably.Realtime/Ably.Rest client. If the key was"
        " embedded in browser or mobile code, replace that usage with token"
        " authentication (an Ably token request signed server-side) rather than"
        " shipping a replacement key. Review the app's connection and channel"
        " activity for publishing or presence you did not initiate while the"
        " key was exposed."
    ),
    tags=["comms", "ably", "realtime", "pubsub", "messaging"],
)


# ===================================================
# GRAFANA CLOUD ACCESS POLICY TOKEN
# ===================================================

GRAFANA_CLOUD_API_TOKEN = SecretPattern(
    id="grafana_cloud_api_token",
    name="Grafana Cloud API Token",
    description=(
        "Grafana Cloud access-policy token — the literal 'glc_' prefix"
        " followed by a base64 body, optionally padded. Minted against an"
        " access policy rather than against a user, and presented as the"
        " password in the HTTP Basic credentials that Alloy, the Grafana"
        " Agent, Prometheus remote-write and the Loki/Tempo/Mimir clients"
        " use. Depending on the policy's scopes it can write metrics, logs"
        " and traces into the stack — or read every series and log line"
        " already there. Distinct from the 'glsa_' service-account token,"
        " which authenticates to a single Grafana instance's HTTP API."
    ),
    provider="grafana",
    severity="high",
    # Prefix per Grafana's own access-policy-token documentation, which
    # states that tokens start with 'glc_'. The body is base64 of a small
    # JSON envelope naming the organization, the token name, the key and the
    # region — which is why the bound is generous ({32,400}) rather than
    # fixed: the encoded length tracks the length of the stack and region
    # names inside it. The alphabet is STANDARD base64 ([A-Za-z0-9+/]) with
    # optional '=' padding, so '+' and '/' are both reachable body
    # characters.
    #
    # entropy_threshold is 0.0 DELIBERATELY, and this is the one field to
    # leave alone here: the body is base64 of ordinary JSON, so it carries
    # long runs of predictable structure and does NOT clear the entropy
    # floors that suit random-body tokens. Any floor high enough to reject a
    # placeholder would reject real tokens first. The precision is carried by
    # the 'glc_' prefix, the 32-character minimum body and the two boundary
    # guards instead.
    #
    # Disjoint from GRAFANA_API_KEY ('glsa_' + 32 alphanumeric + '_' + 8 hex)
    # by prefix and by body shape alike; a test pins that neither claims the
    # other's value.
    # Source: https://grafana.com/docs/grafana-cloud/security-and-account-management/authentication-and-permissions/access-policies/using-an-access-policy-token/
    regex=re.compile(
        r"(?<![0-9A-Za-z_-])"
        r"(?P<secret>glc_[0-9A-Za-z+/]{32,400}={0,3})"
        r"(?![0-9A-Za-z+/=])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # base64-of-JSON body; any floor would sink real tokens first
    context_keywords=[
        "grafana",
        "GRAFANA_CLOUD_API_KEY",
        "access policy",
        "remote_write",
        "alloy",
    ],
    known_test_values={
        # Single-character masks — how documentation and redacted Alloy
        # configs render this token. confidence_base 0.95 sits above the 0.85
        # FP-wordlist gate (scanner.py:197), so the wordlist never gets a
        # chance to price these down; they are pinned here and land at ~0.15.
        "glc_" + "x" * 32,
        "glc_" + "X" * 32,
        "glc_" + "0" * 32,
    },
    recommendation=(
        "Delete this token in the Grafana Cloud portal under Security >"
        " Access Policies, on the policy that issued it, and create a"
        " replacement — then update the Alloy, Grafana Agent, Prometheus"
        " remote-write or Loki/Tempo/Mimir client configuration that presents"
        " it. Scope the audit to the POLICY the token was minted against: if"
        " it carried read scopes, treat every metric series, log line and"
        " trace in those stacks as readable for the exposure window; if it"
        " carried write scopes, review the stacks for injected or deleted"
        " data. Re-issue the replacement with the narrowest scopes and an"
        " expiry date."
    ),
    tags=["monitoring", "grafana", "observability"],
)


# ===================================================
# NYLAS V3 API KEY (2026-09-14)
# ===================================================

# Nylas is a communications-platform API: one integration reads and sends
# email, manages calendars and events, and syncs contacts across the Google,
# Microsoft, IMAP and Exchange accounts ("grants") connected to a Nylas
# application. In Nylas v3 the application's API key is the bearer credential
# for all of it — presented as 'Authorization: Bearer <API_KEY>' — and it is
# typically read from NYLAS_API_KEY.
#
# THE PREFIX IS THE VENDOR'S; THE WIDTH IS MEASURED. Nylas's own CLI and SDK
# documentation spell the key 'nyk_v0_...' and the CLI format-validates on
# that prefix, and GitGuardian's public nylas_api_key detector lists the key
# as prefixed. Nylas's v3 API-key reference describes the key as a bearer
# token but does not print its shape. The body width was measured on
# independent public samples: every real value carried exactly 64 characters
# of [A-Za-z0-9] — no '_' and no '-' — while the only other widths seen were
# obvious short placeholders. No real value is cited or copied; every literal
# in tests and corpus is synthetic.
#
# BOTH GUARDS REFUSE [A-Za-z0-9_-], so a key is never carved out of a longer
# identifier or base64url run, and a body one character too long matches
# nothing rather than being truncated. The leading guard also keeps the regex
# off the 'nyk_' inside 'snyk_' identifiers. The prefix is exact and
# case-sensitive; a docs-typo 'nyl_v0_' placeholder is deliberately not
# accepted.
#
# Severity high: a v3 API key acts as the Nylas application, so it can read
# and send mail, edit calendars and read contacts for every grant the
# application holds.

NYLAS_API_KEY = SecretPattern(
    id="nylas_api_key",
    name="Nylas v3 API Key",
    description=(
        "Nylas v3 API key — the literal 'nyk_v0_' prefix followed by 64"
        " alphanumerics, 71 characters in total. The bearer credential for"
        " the Nylas v3 API: it acts as the Nylas application and can read and"
        " send email, manage calendars and read contacts for every connected"
        " account (grant) that application holds."
    ),
    provider="nylas",
    severity="high",
    # 'nyk_v0_' prefix per Nylas's own CLI and SDK documentation and
    # GitGuardian's public nylas_api_key detector page; the 64-character
    # alphanumeric body was measured on independent public samples. The
    # vendor's v3 reference below documents the key as a bearer token.
    # Guards, confidence and known_test_values are ClassiFinder's own.
    # Source: https://developer.nylas.com/docs/reference/api/manage-api-keys/
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>nyk_v0_[A-Za-z0-9]{64})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # 'nyk_v0_' prefix plus the fixed 64-char body carries the precision
    context_keywords=[
        "nylas",
        "NYLAS_API_KEY",
        "nyk_v0_",
        "api_key_secret",
    ],
    known_test_values={
        # Single-character masks — how docs and redacted configs render this
        # key. confidence_base 0.95 sits above the 0.85 FP-wordlist gate, so
        # they are pinned here and land at ~0.15.
        "nyk_v0_" + "x" * 64,
        "nyk_v0_" + "X" * 64,
        "nyk_v0_" + "0" * 64,
    },
    recommendation=(
        "Delete this API key in the Nylas Dashboard (the application's API"
        " Keys page) and create a replacement, then update every service that"
        " reads NYLAS_API_KEY. A v3 API key acts as the whole application, so"
        " review every grant it holds for unexpected mail sends, message or"
        " contact reads and calendar changes during the exposure window, and"
        " purge the key from repository history."
    ),
    tags=["communications", "nylas", "email", "calendar", "api"],
)


# ===================================================
# MATRIX SYNAPSE ACCESS / REFRESH TOKEN (2026-09-30)
# ===================================================

# Matrix is an open, federated chat protocol; Synapse (element-hq) is its
# reference homeserver and the one most deployments run. A Synapse access token
# is the bearer credential for the Matrix client-server API — presented as
# 'Authorization: Bearer <token>' or '?access_token=<token>' — and bots,
# bridges and integrations typically read it from MATRIX_ACCESS_TOKEN or an
# 'access_token:' key in their config. A refresh token mints new access tokens
# for the same device.
#
# THE FORMAT IS THE VENDOR'S. Synapse's own generate_access_token /
# generate_refresh_token document and build
#     syt_<base64 local part>_<random string>_<base62 crc check>
# (and 'syr_' for refresh tokens). The random string is 20 characters drawn
# from ASCII letters only, and the check is a CRC32 base62-encoded with a
# minimum width of 6 — a CRC32 is always below 62**6, so it is exactly 6
# characters of [0-9A-Za-z]. The localpart segment is the user's localpart as
# UNPADDED STANDARD base64, so it is variable-width and may carry '+' or '/'
# for non-ASCII localparts; '_' and '-' are also accepted there, harmlessly,
# because the fixed '_' + 20 letters + '_' + 6 tail is what anchors the match.
# The localpart segment is bounded at 340 characters (a Matrix user ID is at
# most 255 bytes). Synapse is AGPL-3.0: it is cited as format evidence only and
# no code was copied. The Matrix spec treats access tokens as opaque, so the
# homeserver source is the authoritative reference for this shape.
#
# BOTH GUARDS REFUSE [A-Za-z0-9_-], so a token is never carved out of a longer
# identifier, and a check segment one character too long matches nothing
# rather than being truncated. The prefix is exact and case-sensitive; other
# Synapse token kinds (e.g. login tokens) are not claimed.
#
# Severity high: an access token acts as its user on the homeserver — it can
# read and send messages in every room the user is in, join rooms and change
# account data — and an admin user's token reaches the Synapse admin API.

MATRIX_SYNAPSE_ACCESS_TOKEN = SecretPattern(
    id="matrix_synapse_access_token",
    name="Matrix Synapse Access Token",
    description=(
        "Matrix access token ('syt_') or refresh token ('syr_') minted by the"
        " Synapse homeserver — the prefix, the user's localpart as unpadded"
        " base64, then '_' + 20 letters + '_' + a 6-character base62 check."
        " The bearer credential for the Matrix client-server API: it acts as"
        " its user and can read and send messages in every room they belong to."
    ),
    provider="matrix",
    severity="high",
    # Prefixes, the letters-only 20-character random part and the 6-character
    # base62 CRC check are documented and built by Synapse's own
    # generate_access_token / generate_refresh_token (AGPL; format evidence
    # only, nothing copied). Guards, bounds, confidence and known_test_values
    # are ClassiFinder's own.
    # Source: https://github.com/element-hq/synapse/blob/develop/synapse/handlers/auth.py
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>sy[tr]_[A-Za-z0-9+/_-]{2,340}?_[A-Za-z]{20}_[0-9A-Za-z]{6})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # 'syt_'/'syr_' prefix plus the fixed 20 + 6 tail carries the precision
    context_keywords=[
        "matrix",
        "synapse",
        "MATRIX_ACCESS_TOKEN",
        "access_token",
        "refresh_token",
        "homeserver",
    ],
    known_test_values={
        # Single-character masks for the localparts docs and tutorials use
        # (alice / bob / admin) — how redacted configs render these tokens.
        # confidence_base 0.95 sits above the 0.85 FP-wordlist gate, so they
        # are pinned here and land at ~0.15.
        prefix + localpart + "_" + ch * 20 + "_" + ch * 6
        for prefix in ("syt_", "syr_")
        for localpart in ("YWxpY2U", "Ym9i", "YWRtaW4")
        for ch in ("x", "X")
    },
    recommendation=(
        "Log the token out on its homeserver (POST /_matrix/client/v3/logout"
        " with the token, or delete the device / token via the Synapse admin"
        " API) and issue a new one, then update every bot, bridge or service"
        " that reads it. A leaked refresh token must be revoked with its"
        " device. Review the account's rooms and devices for unexpected"
        " messages, joins or new sessions during the exposure window, and purge"
        " the token from repository history."
    ),
    tags=["communications", "matrix", "synapse", "chat", "api"],
)


# ===================================================
# NOTION API TOKEN — 'ntn_' (2026-09-14)
# ===================================================

# Notion's CURRENT token format. Notion's developer changelog announces that
# from 25 September 2024 newly generated tokens use the 'ntn_' prefix instead
# of 'secret_', explicitly to improve compatibility with secret scanners.
# NOTION_API_KEY above only matches the legacy 'secret_' + 43 form, so every
# token minted since then was invisible to it.
#
# Notion publishes no body length. The shape comes from gitleaks' MIT-licensed
# 'notion-api-token' rule — 'ntn_' + 11 digits + 35 alphanumerics, a
# 46-character body, which every example in that rule matches. Because the
# vendor does not pin it, the alphanumeric tail accepts a modest 33-37 range
# (a 44-48 character body) instead of the exact split; the 11-digit head is
# kept as the load-bearing anchor. The right guard refuses any further
# alphanumeric, so an overlong run matches nothing rather than being cut.
#
# Severity high: an integration token reads and writes every page and
# database the integration was shared with.

NOTION_API_TOKEN_NTN = SecretPattern(
    id="notion_api_token_ntn",
    name="Notion API Token (ntn_)",
    description=(
        "Notion integration / API token in the current format — the literal"
        " 'ntn_' prefix, 11 digits, then 33-37 alphanumerics (46-character body"
        " in practice). Replaced the legacy 'secret_' prefix in September 2024."
        " Grants access to every page and database shared with the integration."
    ),
    provider="notion",
    severity="high",
    # Prefix per Notion's developer changelog (ntn_ replaces secret_, 2024-09-25):
    #   https://developers.notion.com/page/changelog
    # Body shape from gitleaks (MIT) rule 'notion-api-token', config/gitleaks.toml.
    # Source: https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>ntn_[0-9]{11}[A-Za-z0-9]{33,37})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # 'ntn_' + 11-digit head carries the precision
    context_keywords=[
        "notion",
        "NOTION_API_KEY",
        "NOTION_TOKEN",
        "notion_secret",
        "Notion-Version",
        "ntn_",
    ],
    known_test_values={
        # Fills used to redact a token. Built by concatenation so no
        # contiguous token literal is committed to the public engine repo.
        "nt" + "n_" + "0" * 46,
        "nt" + "n_" + "0" * 11 + "x" * 35,
        "nt" + "n_" + "0" * 11 + "X" * 35,
    },
    recommendation=(
        "Refresh (rotate) this token on the integration's page at"
        " notion.so/profile/integrations — or delete the integration — and"
        " update NOTION_TOKEN wherever it is configured. Review which pages and"
        " databases the integration was connected to and their page history"
        " for the exposure window, and share the replacement with only the"
        " pages it needs."
    ),
    tags=["saas", "notion"],
)


# ===================================================
# POWER AUTOMATE / LOGIC APPS WEBHOOK SAS URL (2026-09-14)
# ===================================================

# The callback URL of a Power Automate (or Azure Logic Apps) 'When an HTTP
# request is received' trigger — which is also the URL a Microsoft Teams
# Workflows-based incoming webhook hands out:
#
#   https://prod-NN.<region>.logic.azure.com:443/workflows/<32-hex id>
#     /triggers/<name>/paths/invoke?api-version=...&sp=%2Ftriggers%2Fmanual
#     %2Frun&sv=1.0&sig=<43 base64url>
#
# The URL IS the credential: the 'sig' query parameter is a SAS signature,
# and Microsoft's own page on regenerating the SAS key says the new key "is
# reflected in the sig= parameter of the HTTP trigger URL". Anyone holding the
# whole URL can invoke the flow with any payload. GitHub's secret-scanning
# partner catalog lists it as 'power_automate_webhook_sas'.
#
# Like SLACK_WEBHOOK_URL and TEAMS_WEBHOOK_URL, the secret group is the WHOLE
# URL, so redaction removes the host, workflow id and signature together.
# Anchors: the '.logic.azure.com' host, '/workflows/' + a 32-hex id,
# '/triggers/<name>/paths/invoke', and a 'sig=' parameter of 43 base64url
# characters (a 32-byte HMAC, unpadded) somewhere in the query string — up to
# six other parameters may precede it, in any order.
#
# DISJOINT FROM azure_storage_sas_token: that pattern requires 'sv=' to be a
# 20YY-MM-DD date, and a workflow URL carries 'sv=1.0'. A test pins it.

POWER_AUTOMATE_WEBHOOK_SAS_URL = SecretPattern(
    id="power_automate_webhook_sas_url",
    name="Power Automate / Logic Apps Webhook SAS URL",
    description=(
        "Power Automate or Azure Logic Apps HTTP-trigger callback URL on"
        " '*.logic.azure.com' — '/workflows/<id>/triggers/<name>/paths/invoke'"
        " with a SAS 'sig=' signature in the query string. Anyone holding the"
        " URL can trigger the flow; it is also the URL Teams Workflows webhooks"
        " use."
    ),
    provider="microsoft",
    severity="high",
    # Trigger-URL layout and "the new key is reflected in the sig= parameter"
    # per Microsoft's Power Automate SAS-key page; catalog row
    # 'power_automate_webhook_sas' in GitHub's supported secret-scanning patterns.
    # Format per https://learn.microsoft.com/power-automate/regenerate-sas-key
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>https://[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,3}"
        r"\.logic\.azure\.com(?::443)?"
        r"/workflows/[0-9a-f]{32}/triggers/[A-Za-z0-9_.~%-]{1,80}/paths/invoke"
        r"(?:/[^\s?#" '"' r"'<>]{0,200})?"
        r"\?(?:[^\s#&" '"' r"'<>]{1,200}&){0,6}"
        r"sig=[A-Za-z0-9_-]{43})"
        r"(?![A-Za-z0-9_%-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # host + workflow id + trigger path + sig are the anchor
    context_keywords=[
        "logic.azure.com",
        "power automate",
        "powerautomate",
        "flow",
        "workflows",
        "webhook",
        "teams",
    ],
    known_test_values={
        # A zero-filled redaction of the canonical manual-trigger URL. Split
        # so no contiguous URL literal is committed to the public engine repo.
        "https://prod-00.westus.logic" + ".azure.com:443/workflows/" + "0" * 32
        + "/triggers/manual/paths/invoke?api-version=2016-06-01"
        + "&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=" + "0" * 43,
        "https://prod-00.westus.logic" + ".azure.com:443/workflows/" + "0" * 32
        + "/triggers/manual/paths/invoke?api-version=2016-06-01"
        + "&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=" + "X" * 43,
    },
    recommendation=(
        "Regenerate the flow's SAS key so the old 'sig=' stops working (the"
        " Power Automate 'regenerateAccessKey' call, or Logic Apps > Access"
        " keys > Regenerate), or delete and re-create the HTTP trigger, then"
        " update every caller — including Teams channels posting through a"
        " Workflows webhook. Review the flow's run history for invocations you"
        " did not make, and add a trigger condition or OAuth (Entra ID) trigger"
        " authentication so the URL alone is no longer enough."
    ),
    tags=["comms", "microsoft", "power-automate", "logic-apps", "webhook"],
)


# ===================================================
# WECOM (WECHAT WORK) GROUP ROBOT WEBHOOK
# ===================================================
# Like SLACK_WEBHOOK_URL and TEAMS_WEBHOOK_URL, the secret group is the WHOLE
# URL: the fixed qyapi.weixin.qq.com host + /cgi-bin/webhook/ path is the
# anchor, and the 8-4-4-4-12 'key' query value is the robot's call credential.
# The same key drives both the 'send' and 'upload_media' endpoints. Real keys
# look like lowercase-hex UUIDs, but the vendor's examples are partly masked
# with non-hex letters, so the body is alphanumeric. Independently authored;
# no third-party detector consulted.

WECOM_WEBHOOK_URL = SecretPattern(
    id="wecom_webhook_url",
    name="WeCom (WeChat Work) Group Robot Webhook URL",
    description=(
        "WeCom (WeChat Work) group robot webhook URL on"
        " 'qyapi.weixin.qq.com/cgi-bin/webhook/send' or '/upload_media' with an"
        " 8-4-4-4-12 'key' query value. Anyone holding the URL can post"
        " messages and files into the group chat."
    ),
    provider="tencent",
    severity="medium",
    # Format per https://developer.work.weixin.qq.com/document/path/91770
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>https?://qyapi\.weixin\.qq\.com/cgi-bin/webhook/"
        r"(?:send|upload_media)\?key="
        r"[A-Za-z0-9]{8}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{12})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # host + webhook path + 8-4-4-4-12 key are the anchor
    context_keywords=["wecom", "wechat", "weixin", "qyapi", "webhook", "robot"],
    known_test_values={
        # The vendor doc's own masked example key, plus all-zero / all-x
        # placeholders, on both endpoints. Split so no contiguous URL literal
        # is committed to the public engine repo.
        "https://qyapi.weixin" + ".qq.com/cgi-bin/webhook/" + _path + "?key=" + _key
        for _path in ("send", "upload_media")
        for _key in (
            "693a91f6-7xxx-4bc4" + "-97a0-0ec2sifa5aaa",
            "00000000-0000-0000" + "-0000-000000000000",
            "xxxxxxxx-xxxx-xxxx" + "-xxxx-xxxxxxxxxxxx",
        )
    },
    recommendation=(
        "Remove the group robot (or re-create it) in the WeCom group chat's"
        " robot settings so the old webhook key stops working, then update"
        " every caller with the new URL. Keep the webhook address out of code,"
        " docs and public repositories; anyone holding it can post spam or"
        " phishing messages into the group."
    ),
    tags=["comms", "tencent", "wecom", "wechat-work", "webhook"],
)


# ===================================================
# LARK / FEISHU CUSTOM BOT WEBHOOK (2026-12-15)
# ===================================================
# Like SLACK_WEBHOOK_URL and WECOM_WEBHOOK_URL, the secret group is the WHOLE
# URL: the fixed open.feishu.cn (China) / open.larksuite.com (international)
# host + /open-apis/bot/v2/hook/ path is the anchor, and the trailing hook id
# is the bot's call credential. The vendor shows the hook id only masked; the
# 8-4-4-4-12 hex (UUID) width is matched case-insensitively. The optional
# signature-verification secret is a separate credential and is out of scope.
# Independently authored; no third-party detector consulted.

LARK_WEBHOOK_URL = SecretPattern(
    id="lark_webhook_url",
    name="Lark / Feishu Custom Bot Webhook URL",
    description=(
        "Lark / Feishu custom bot webhook URL on"
        " 'open.feishu.cn' or 'open.larksuite.com' at"
        " '/open-apis/bot/v2/hook/' with an 8-4-4-4-12 hex hook id. Anyone"
        " holding the URL can post messages into the group chat."
    ),
    provider="lark",
    severity="medium",
    # Format per https://open.larksuite.com/document/client-docs/bot-v3/add-custom-bot
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>https?://open\.(?:feishu\.cn|larksuite\.com)/open-apis/bot/v2/hook/"
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # host + bot hook path + 8-4-4-4-12 hex are the anchor
    context_keywords=["lark", "larksuite", "feishu", "webhook", "bot", "hook"],
    known_test_values={
        # All-zero and sequential placeholder hook ids on both hosts. Split so
        # no contiguous URL literal is committed to the public engine repo.
        _scheme + "://open." + _host + "/open-apis/bot/v2/hook/" + _hook
        for _scheme in ("https", "http")
        for _host in ("feishu" + ".cn", "larksuite" + ".com")
        for _hook in (
            "00000000-0000-0000" + "-0000-000000000000",
            "12345678-1234-1234" + "-1234-123456789012",
        )
    },
    recommendation=(
        "Remove the custom bot from the Lark / Feishu group (or reset its"
        " webhook address in the bot settings) so the old hook id stops"
        " working, then update every caller with the new URL. Keep the webhook"
        " address out of code, docs and public repositories; anyone holding it"
        " can post spam or phishing messages into the group."
    ),
    tags=["comms", "lark", "feishu", "bytedance", "webhook"],
)


# ===================================================
# DINGTALK CUSTOM ROBOT WEBHOOK (2026-12-16)
# ===================================================
# Like SLACK_WEBHOOK_URL, WECOM_WEBHOOK_URL and LARK_WEBHOOK_URL, the secret
# group is the WHOLE URL: the fixed oapi.dingtalk.com host + /robot/send path +
# access_token query parameter is the anchor, and the token is the robot's
# call credential. The vendor shows the token only as a placeholder; the
# 64-lowercase-hex width is MEASURED, not vendor-stated. A trailing
# &timestamp=..&sign=.. (signed robots) is left outside the span. The signing
# secret ('SEC...') is a separate credential and is out of scope.
# Independently authored; no third-party detector consulted.

DINGTALK_WEBHOOK_URL = SecretPattern(
    id="dingtalk_webhook_url",
    name="DingTalk Custom Robot Webhook URL",
    description=(
        "DingTalk custom robot webhook URL on 'oapi.dingtalk.com' at"
        " '/robot/send' with a 64-character lowercase hex 'access_token'."
        " Anyone holding the URL can post messages into the group chat."
    ),
    provider="dingtalk",
    severity="medium",
    # Format per https://open.dingtalk.com/document/development/custom-robots-send-group-messages
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>https?://oapi\.dingtalk\.com/robot/send\?access_token="
        r"[0-9a-f]{64})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # host + /robot/send + access_token= + 64 hex are the anchor
    context_keywords=["dingtalk", "dingding", "webhook", "robot", "access_token"],
    known_test_values={
        # All-zero, single-letter and sequential placeholder tokens. Split so
        # no contiguous URL literal is committed to the public engine repo.
        _scheme + "://oapi." + "dingtalk.com/robot/send?access_" + "token=" + _token
        for _scheme in ("https", "http")
        for _token in ("0" * 64, "a" * 64, "f" * 64, "0123456789abcdef" * 4)
    },
    recommendation=(
        "Delete the custom robot from the DingTalk group (or reset its webhook"
        " in the robot settings) so the old access_token stops working, then"
        " update every caller with the new URL. Turn on signing or an IP"
        " allowlist for the replacement robot. Keep the webhook address out of"
        " code, docs and public repositories; anyone holding it can post spam"
        " or phishing messages into the group."
    ),
    tags=["comms", "dingtalk", "alibaba", "webhook"],
)


# ===================================================
# MIRO OAUTH ACCESS / REFRESH TOKEN — 'eyJtaXJvLm9yaWdpbiI6' (2026-10-06)
# ===================================================

# Miro (online whiteboard) issues OAuth 2.0 access and refresh tokens that
# carry no vendor prefix in the usual sense, but every one starts with the
# same base64url header: base64 of the JSON fragment {"miro.origin":"<region>"}
# (for example 'eu01' or 'us01'), then '_', then a random base64url tail.
# The fixed 20-character opening 'eyJtaXJvLm9yaWdpbiI6' is base64 of
# '{"miro.origin":' and is unique to Miro, so it anchors the token as
# strongly as a literal prefix.
#
# THE SHAPE IS THE VENDOR'S OWN PUBLISHED RESPONSE. Miro's REST API reference
# for 'Get new access token using refresh token' shows a JSON response whose
# access_token and refresh_token are both '<header>_<27-char tail>'. The
# header remainder after the fixed opening is the base64 of the region
# string ('ImV1MDEifQ' for eu01 — 10 characters for a 4-character region);
# {6,20} leaves room for longer region names. The tail range {24,28} brackets
# the documented 27 characters.
#
# NOT A JWT: there are no '.' separators, so jwt_token never fires. Both
# guards refuse [A-Za-z0-9_-], so a 29th tail character matches nothing
# rather than being truncated.
#
# Severity high: the access token acts as the user on every board the app is
# scoped to for an hour, and the identically shaped refresh token mints new
# access tokens for 60 days. One pattern covers both.

MIRO_OAUTH_ACCESS_TOKEN = SecretPattern(
    id="miro_oauth_access_token",
    name="Miro OAuth Access Token",
    description=(
        "Miro OAuth 2.0 access or refresh token — a base64url header encoding"
        " {\"miro.origin\":\"<region>\"} (always opening 'eyJtaXJvLm9yaWdpbiI6'),"
        " an underscore, then a random base64url tail. Grants API access to the"
        " user's Miro boards within the app's scopes."
    ),
    provider="miro",
    severity="high",
    # Shape '<base64 {"miro.origin":"eu01"}>_<27 base64url>' for both the
    # access_token and refresh_token in the vendor's own response example.
    # Guards, header/tail ranges, confidence and known_test_values are
    # ClassiFinder's own.
    # Source: https://developers.miro.com/reference/get-new-access-token-using-refresh-token
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>eyJtaXJvLm9yaWdpbiI6[A-Za-z0-9]{6,20}_[A-Za-z0-9_-]{24,28})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=[
        "miro",
        "MIRO_ACCESS_TOKEN",
        "MIRO_TOKEN",
        "MIRO_REFRESH_TOKEN",
        "api.miro.com",
        "access_token",
        "refresh_token",
    ],
    known_test_values={
        # Miro's own API-reference response examples (access_token and
        # refresh_token). Registered so the documented values down-score to
        # ~0.15. Built by concatenation so no contiguous token literal sits in
        # source.
        "eyJtaXJvLm9yaWdpbiI6" + "ImV1MDEifQ" + "_" + "o-P91OccaII0A63CDSK--x21xiI",
        "eyJtaXJvLm9yaWdpbiI6" + "ImV1MDEifQ" + "_" + "-PIBKmE9rzQuL3bUeAvUEGFEhLk",
        # Single-character masks over the eu01 / us01 headers.
        "eyJtaXJvLm9yaWdpbiI6" + "ImV1MDEifQ" + "_" + "x" * 27,
        "eyJtaXJvLm9yaWdpbiI6" + "ImV1MDEifQ" + "_" + "X" * 27,
        "eyJtaXJvLm9yaWdpbiI6" + "InVzMDEifQ" + "_" + "x" * 27,
        "eyJtaXJvLm9yaWdpbiI6" + "InVzMDEifQ" + "_" + "X" * 27,
    },
    recommendation=(
        "Revoke this token through Miro's revoke-token endpoint (or uninstall"
        " and reinstall the app for the affected team), then update every"
        " service that holds it. A leaked refresh token keeps minting access"
        " tokens for up to 60 days, so revoke it too. Store Miro tokens in a"
        " secrets manager and purge them from repository history."
    ),
    tags=["comms", "miro", "collaboration", "oauth"],
)


# ===================================================
# MAILERSEND API TOKEN — 'mlsn.' (2026-10-15)
# ===================================================
# MailerSend (transactional email) API token: the literal 'mlsn.' prefix
# followed by exactly 64 lowercase hex characters, 69 in total. Sent as a
# Bearer token to api.mailersend.com; depending on its scopes it can send
# email, read activity and manage domains, templates, webhooks and other
# tokens.
# - PREFIX, VENDOR-DOCUMENTED: MailerSend's own CLI docs set
#   MAILERSEND_API_TOKEN="mlsn.your_token_here".
# - WIDTH + ALPHABET, MEASURED: the vendor does not publish the body. Every
#   public value measured was exactly 64 lowercase hex characters; the
#   measured sources are not named because they hold live keys. A looser
#   third-party range ([A-Za-z0-9]{30,100}) was deliberately not adopted.
# Guards refuse [A-Za-z0-9_-] on both sides, so a 65th hex character matches
# nothing rather than being truncated. 'mlsn' is deliberately not a context
# keyword (it would self-match the token and inflate the base). Guards,
# confidence and test values are ClassiFinder's own.

MAILERSEND_API_TOKEN = SecretPattern(
    id="mailersend_api_token",
    name="MailerSend API Token",
    description=(
        "MailerSend API token — 'mlsn.' followed by 64 lowercase hex"
        " characters. Grants access to the MailerSend API: sending email and,"
        " depending on scopes, managing domains, templates, webhooks and tokens."
    ),
    provider="mailersend",
    severity="high",
    # Source: https://developers.mailersend.com/tools/cli
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>mlsn\.[a-f0-9]{64})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # vendor prefix + fixed-width hex body carry the precision
    context_keywords=[
        "mailersend",
        "MAILERSEND_API_TOKEN",
        "MAILERSEND_API_KEY",
        "api.mailersend.com",
        "api_token",
    ],
    known_test_values={
        # Single-character masks — how docs and redacted configs render this
        # token. Pinned here (~0.15). Built by concatenation: no contiguous
        # token literal sits in source.
        "ml" + "sn." + fill * 64
        for fill in ("0", "a", "f")
    },
    recommendation=(
        "Delete this token in the MailerSend dashboard (Integrations > API"
        " tokens, or per domain under Domains > API tokens), create a"
        " replacement with only the scopes the service needs, and update every"
        " deployment that uses it. Review recent email activity and domain,"
        " webhook and token changes for misuse."
    ),
    tags=["comms", "mailersend", "email"],
)


# ===================================================
# LIVEBLOCKS SECRET KEY — 'sk_prod_' (2026-11-02)
# ===================================================
# Liveblocks (realtime collaboration infrastructure) secret API key: the
# literal 'sk_prod_' prefix followed by exactly 64 base64url characters. It is
# the server-side credential — passed as `secret` to the @liveblocks/node
# client and as a Bearer token to api.liveblocks.io — that mints ID / access
# tokens for every user, and reads and writes every room, thread and
# notification in the project.
# - PREFIX, VENDOR SOURCE: Liveblocks' own authentication docs show the
#   server client constructed with `secret: "sk_prod_..."` and distinguish the
#   secret key from the prototyping-only public key ('pk_').
# - WIDTH AND CHARSET ARE MEASURED, NOT VENDOR-DOCUMENTED: a narrow 2026-11-02
#   survey of public .env files found ten distinct real values across ten
#   repositories, every one a 64-character body over [A-Za-z0-9_-] (with '_'
#   and '-' present in several) and no other width. The measured sources are
#   deliberately not named because they hold live keys.
# - NOT MATCHED: the 'sk_dev_' development-key sibling is UNMEASURED (the docs
#   only ever show 'sk_dev_123') and is deliberately not inferred from the
#   production shape; public keys ('pk_prod_' / 'pk_dev_') are not secrets.
# - DISJOINT from stripe_live_secret_key / stripe_test_secret_key ('sk_live_'
#   / 'sk_test_') and cartesia_api_key ('sk_car_'): the literal 'sk_prod_'
#   cannot satisfy any of them.
#
# Guards refuse [A-Za-z0-9_-] on both sides, so a 65th body character matches
# nothing rather than being truncated. Confidence 0.90 (vendor prefix,
# measured width), no entropy gate, severity high: the key impersonates any
# user and owns every room's data.

LIVEBLOCKS_SECRET_KEY = SecretPattern(
    id="liveblocks_secret_key",
    name="Liveblocks Secret Key",
    description=(
        "Liveblocks secret API key — the literal 'sk_prod_' prefix followed by"
        " exactly 64 base64url characters. The server-side credential that"
        " mints user tokens and reads and writes every room, thread and"
        " notification in the project. The 'sk_dev_' sibling is not matched."
    ),
    provider="liveblocks",
    severity="high",
    # Prefix per Liveblocks' own authentication docs (`secret: "sk_prod_..."`);
    # the 64-character base64url body is measured on public values. Guards,
    # confidence and known_test_values are ClassiFinder's own. Independently
    # authored; no third-party detector consulted.
    # Source: https://liveblocks.io/docs/api-reference/authentication
    regex=re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>sk_prod_[A-Za-z0-9_-]{64})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,  # literal prefix plus exact width carries the precision
    context_keywords=[
        "liveblocks",
        "LIVEBLOCKS_SECRET_KEY",
        "api.liveblocks.io",
        "@liveblocks/node",
        "secret",
    ],
    known_test_values={
        # Single-character masks at the measured width. Built by concatenation
        # so no scannable key literal exists in source. (The docs' own
        # 'sk_prod_xxxxxxxxxxxxxxxxxxxxxxxx' is 24 wide and never matches.)
        "sk_" + "prod_" + fill * 64
        for fill in ("x", "X", "0")
    },
    recommendation=(
        "Roll the secret key in the Liveblocks dashboard under the project's"
        " API keys and update every server, edge function and CI job that"
        " constructs the @liveblocks/node client or calls api.liveblocks.io."
        " Treat every room, thread and user token issued while the key was"
        " exposed as potentially read or modified by a third party."
    ),
    tags=["comms", "liveblocks", "collaboration", "realtime"],
)


# ===================================================
# NTFY ACCESS TOKEN — 'tk_' (2026-11-05)
# ===================================================
# ntfy (open-source pub-sub push notifications — ntfy.sh and self-hosted
# servers) access token: the literal 'tk_' prefix followed by exactly 29
# lowercase alphanumeric characters, 32 characters in all. Issued by
# 'ntfy token add' (or provisioned server-side through auth-tokens /
# NTFY_AUTH_TOKENS) and carried as 'Authorization: Bearer tk_...', as the
# password of an empty-user basic-auth pair ('curl -u :tk_...'), as the
# client's --token / NTFY_TOKEN / default-token, and as the server's
# upstream-access-token / NTFY_UPSTREAM_ACCESS_TOKEN. It acts as the owning
# user: every topic that user may read or publish to (an admin's token is
# every topic plus user management).
# - PREFIX + WIDTH + ALPHABET, VENDOR-STATED (source, not measured): in
#   binwiederhier/ntfy (Apache-2.0 / GPL-2.0 dual-licensed) user/manager.go
#   sets tokenPrefix = "tk_" and tokenLength = 32; user/util.go
#   GenerateToken() returns util.RandomLowerStringPrefix(tokenPrefix,
#   tokenLength), whose alphabet (util/util.go
#   randomStringLowerCaseCharset) is [a-z0-9], so every generated token is
#   'tk_' + 29 lowercase alnum; docs/config.md states a token "must start
#   with tk_ and be 32 characters long (including the prefix)" and prints
#   three full examples. The server's own validator (user/util.go
#   allowedTokenRegex, ^tk_[-_A-Za-z0-9]{29}$) is wider because
#   admin-provisioned auth-tokens may carry upper-case, '-' and '_'; the
#   generator alphabet is what is matched because it is what every real
#   documented token looks like and it keeps snake_case identifiers out.
#
# 'tk_' is short and semi-generic (Tk / Tkinter identifiers, 'tk_' ticket
# ids), so precision comes from the shape rather than the prefix: the body
# alphabet excludes '_', '-' and upper-case, so a snake_case or camelCase
# identifier (tk_focusFollowsMouse, tk_update_handler) can never fit the
# shape; both guards refuse [A-Za-z0-9_-], so 'tk_' is never carved out of a
# longer identifier and a 28- or 30-character body matches nothing rather
# than being truncated; a 3.5-bit entropy gate sinks single-character masks
# and repeated-pair fillers (random base36 bodies score >= ~3.8 bits at p0.1
# as a 32-character token and the three vendor examples score 4.33-4.45, so
# the gate costs no measurable recall); and confidence_base 0.85 sits AT the
# 0.85 FP-wordlist gate, so a real token whose body happens to spell 'test'
# is not penalised, while the ntfy context keywords lift real carriers above
# it. Severity medium: topic publish / subscribe access as the owning user,
# not infrastructure.

NTFY_ACCESS_TOKEN = SecretPattern(
    id="ntfy_access_token",
    name="ntfy Access Token",
    description=(
        "ntfy (pub-sub push notifications, ntfy.sh or self-hosted) access"
        " token — the literal 'tk_' prefix followed by exactly 29 lowercase"
        " alphanumeric characters (32 in all). Sent as 'Authorization:"
        " Bearer tk_...', as 'curl -u :tk_...' or via NTFY_TOKEN; whoever"
        " holds it publishes to and reads every topic the owning user can"
        " (an admin's token also manages users)."
    ),
    provider="ntfy",
    severity="medium",
    # Source: https://github.com/binwiederhier/ntfy/blob/main/user/util.go
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>tk_[a-z0-9]{29})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.85,
    entropy_threshold=3.5,  # random base36 bodies score >= ~3.8 bits; masks / fillers fall below
    context_keywords=[
        "ntfy",
        "NTFY_TOKEN",
        "NTFY_AUTH_TOKENS",
        "ntfy.sh",
        "Authorization: Bearer tk_",
        "auth-tokens",
        "default-token",
        "upstream-access-token",
    ],
    known_test_values={
        # Single-character masks — how docs and redacted configs render this
        # token — plus sequential-digit masks, which clear the entropy gate.
        # Pinned (~0.15). Built by concatenation: no contiguous token literal
        # sits in source.
        *("tk" + "_" + fill * 29 for fill in ("x", "0", "a")),
        *("tk" + "_" + (run * 3)[:29] for run in ("0123456789", "1234567890")),
        # The three full example tokens the vendor prints in docs/config.md
        # (ntfy token list output and the auth-tokens / NTFY_AUTH_TOKENS
        # provisioning examples) — public, never live.
        "tk" + "_" + "7eevizlsiwf9yi4uxsrs83r4352o0",
        "tk" + "_" + "3gd7d2yftt4b8ixyfe9mnmro88o76",
        "tk" + "_" + "f099we8uzj7xi5qshzajwp6jffvkz",
    },
    recommendation=(
        "Revoke the token with 'ntfy token remove <user> <token>' (or drop it"
        " from the server's auth-tokens / NTFY_AUTH_TOKENS), issue a"
        " replacement with 'ntfy token add' and update every publisher,"
        " subscriber and client config (--token, NTFY_TOKEN, default-token,"
        " upstream-access-token) that used it. Check the owning user's topics"
        " for messages you did not send."
    ),
    tags=["comms", "ntfy", "notifications", "push"],
)


# ===================================================
# PUBNUB SECRET KEY — 'sec-c-' (2026-11-09)
# ===================================================
# PubNub keyset secret key: the literal 'sec-c-' prefix followed by 48
# base64 characters, 54 in all. The secret key signs Access Manager grants
# and server-side admin calls; PubNub's own keyset docs say it "grants
# privileged access to your PubNub application" and must never ship in
# client code. The keyset's publish ('pub-c-') and subscribe ('sub-c-')
# keys are client-side identifiers that ship in browser / mobile bundles by
# design and are deliberately NOT matched.
# - PREFIX + ALPHABET, VENDOR-STATED: PubNub's own JavaScript SDK
#   (pubnub/javascript docs-snippets/harness/redact.cjs) masks "any key
#   shaped like ... sec-c-<base64>" and notes "secret keys can contain +, /
#   and ="; PubNub's own Go SDK (pubnub/go config.go) renders a redacted
#   secret key as 'sec-c-YT... (len=54)'.
# - WIDTH, MEASURED: 54 total (sec-c- + 48) — consistent with the vendor's
#   len=54 and with base64 of a 36-character UUID string (no padding).
#
# Precision comes from the six-character 'sec-c-' literal plus the exact
# 48-wide base64 body; both guards refuse word characters (and the right
# guard also '+', '/', '='), so a 47- or 49-wide body matches nothing.
# confidence_base 0.92 sits above the 0.85 FP-wordlist gate (base64 bodies
# can spell 'test' / 'demo'); a 3.5-bit entropy gate sinks masks (random
# bodies score >= ~4.4 bits as a 54-character key).

PUBNUB_SECRET_KEY = SecretPattern(
    id="pubnub_secret_key",
    name="PubNub Secret Key",
    description=(
        "PubNub keyset secret key — the literal 'sec-c-' prefix followed by 48"
        " base64 characters (54 in all). Server-side only: it signs Access"
        " Manager grants and admin calls for the whole keyset. The public"
        " 'pub-c-' / 'sub-c-' publish and subscribe keys are not matched."
    ),
    provider="pubnub",
    severity="high",
    # Source: https://github.com/pubnub/javascript/blob/master/docs-snippets/harness/redact.cjs
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>sec-c-[A-Za-z0-9+/]{48})"
        r"(?![A-Za-z0-9+/=_-])",
        re.ASCII,
    ),
    confidence_base=0.92,
    entropy_threshold=3.5,  # random base64 bodies score >= ~4.4 bits; masks fall below
    context_keywords=[
        "pubnub",
        "secret_key",
        "secretKey",
        "PUBNUB_SECRET_KEY",
        "publish_key",
        "subscribe_key",
        "publishKey",
        "subscribeKey",
    ],
    known_test_values={
        # Single-character masks, built by concatenation so no contiguous key
        # literal sits in source. Pinned (~0.15).
        *("sec" + "-c-" + fill * 48 for fill in ("x", "X", "A", "0")),
    },
    recommendation=(
        "Rotate the keyset's secret key in the PubNub Admin Portal (stage the"
        " replacement, move every server that signs Access Manager grants to it,"
        " then retire the old key) and audit Access Manager grants issued while"
        " it was exposed. Never ship the secret key in client code."
    ),
    tags=["comms", "pubnub", "realtime", "pubsub"],
)


# ===================================================
# SMTP2GO API KEY — 'api-' + 32 alnum, context-gated (2026-11-10)
# ===================================================
# SMTP2GO API key: the literal 'api-' prefix followed by 32 alphanumeric
# characters (36 in all). The key authenticates the SMTP2GO REST API
# (api.smtp2go.com/v3) and can send mail as the account. The shape is weak
# and not unique ('api-' + 32 alnum is a common identifier shape), so this
# detector is context-gated: it only fires when an SMTP2GO-qualified label
# sits before the value on the same line (SMTP2GO_API_KEY, the
# X-Smtp2go-Api-Key header, an api.smtp2go.com request carrying an api_key
# field). A bare 'api-<32>' string matches nothing.
# - FORMAT, VENDOR-STATED: SMTP2GO's own Go SDK (smtp2go-oss/smtp2go-go
#   core.go) validates keys with APIKeyRegexp = ^api-[a-zA-Z0-9]{32}$ before
#   every request and reads the SMTP2GO_API_KEY env var and the
#   X-Smtp2go-Api-Key header.
# The (?i:...) scope covers the label only; the body stays case-sensitive
# alphanumeric. confidence_base 0.60 reflects the format-only body.

SMTP2GO_API_KEY = SecretPattern(
    id="smtp2go_api_key",
    name="SMTP2GO API Key",
    description=(
        "SMTP2GO API key — the literal 'api-' prefix followed by 32"
        " alphanumeric characters (36 in all). Authenticates the SMTP2GO REST"
        " API and can send email as the account. The body shape is generic, so"
        " the detector is context-gated and only fires when an SMTP2GO label"
        " (SMTP2GO_API_KEY, X-Smtp2go-Api-Key, or an api.smtp2go.com request"
        " with an api_key field) precedes the value on the same line."
    ),
    provider="smtp2go",
    severity="high",
    # Source: https://github.com/smtp2go-oss/smtp2go-go/blob/master/core.go
    regex=re.compile(
        r"(?i:smtp2go[^\n]{0,120}?api[_-]?key)"
        r"[\"'\s]*[=:][\"'\s]*"
        r"(?P<secret>api-[A-Za-z0-9]{32})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.60,  # format-only body; the SMTP2GO label is the gate
    entropy_threshold=3.0,  # penalize low-entropy placeholders
    context_keywords=[
        "smtp2go",
        "SMTP2GO_API_KEY",
        "X-Smtp2go-Api-Key",
        "api.smtp2go.com",
    ],
    known_test_values={
        # Sequential / single-character placeholders, built by concatenation
        # so no contiguous key literal sits in source. Pinned (~0.15).
        "api" + "-" + "0123456789abcdef" + "0123456789abcdef",
        "api" + "-" + "0123456789ABCDEF" + "0123456789ABCDEF",
        *("api" + "-" + fill * 32 for fill in ("x", "X", "A", "0")),
    },
    recommendation=(
        "Revoke this key in the SMTP2GO dashboard (Settings > API Keys) and"
        " create a replacement with the narrowest permissions the sender needs."
        " Review the account's sent-mail activity for messages you did not"
        " send, and keep the key in a secret store or environment variable."
    ),
    tags=["comms", "smtp2go", "email"],
)


# ===================================================
# DOCUMENSO API TOKEN (2026-12-17)
# ===================================================
# Documenso (open-source e-signature platform) API tokens are minted by the
# vendor's own server as 'api_' + 16 characters from the lowercase base36
# alphabet [0-9a-z] (20 characters in all); only a hash is stored and the
# plaintext is shown once. A token authenticates the Documenso REST API as
# its owner (read, create and send documents for signature). The 'api_'
# prefix is generic, so this detector is context-gated: it only fires when
# the word 'documenso' (DOCUMENSO_API_TOKEN, a Documenso config key, or a
# documenso.com request URL, before or after the value) is on the same line. A bare
# 'api_<16>' string matches nothing. The digit lookahead rejects all-letter
# bodies (about 0.5% of real tokens), which are far likelier to be words.
# - FORMAT, VENDOR-SOURCE: documenso/documenso create-api-token.ts builds
#   `api_${alphaid(16)}`; universal/id.ts defines alphaid as a nanoid
#   customAlphabet of '0123456789abcdefghijklmnopqrstuvwxyz'.
# The (?i:...) scope covers the label only; the body stays lowercase.
# confidence_base 0.85 is the floor that keeps real tokens above the
# FP-wordlist band; not anchored enough for auto-merge (human tier).

DOCUMENSO_API_TOKEN = SecretPattern(
    id="documenso_api_token",
    name="Documenso API Token",
    description=(
        "Documenso API token — the literal 'api_' prefix followed by 16"
        " lowercase alphanumeric characters (20 in all) with at least one"
        " digit. Authenticates the Documenso REST API as the token owner. The"
        " prefix is generic, so the detector is context-gated and only fires"
        " when the word 'documenso' precedes the value on the same line."
    ),
    provider="documenso",
    severity="high",
    # Source: https://github.com/documenso/documenso/blob/main/packages/lib/server-only/public-api/create-api-token.ts
    regex=re.compile(
        r"(?:(?i:documenso)[^\n]{0,120}?|(?=[^\n]{0,160}(?i:documenso)))"
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>api_(?=[a-z]*[0-9])[0-9a-z]{16})"
        r"(?![0-9A-Za-z_])",
        re.ASCII,
    ),
    confidence_base=0.85,  # generic prefix; the documenso label is the gate
    entropy_threshold=0.0,
    context_keywords=[
        "documenso",
        "DOCUMENSO_API_TOKEN",
        "documenso.com",
        "Authorization",
    ],
    known_test_values={
        # Sequential / single-character placeholders, built by concatenation
        # so no contiguous token literal sits in source. Pinned (~0.15).
        "api" + "_" + "0123456789abcdef",
        "api" + "_" + "0" * 16,
        "api" + "_" + "1" * 16,
        "api" + "_" + "a1" * 8,
    },
    recommendation=(
        "Delete the token in Documenso (Settings > API Tokens) and create a"
        " new one, then update every caller from a secret manager or"
        " environment variable. Review the account's recent documents and"
        " webhook activity for anything you did not send. Keep tokens out of"
        " code, docs and public repositories."
    ),
    tags=["comms", "documenso", "esignature", "api-token"],
)


# ===================================================
# DATADOG — PERSONAL ACCESS TOKEN (2026-12-21)
# ===================================================

# Datadog personal access tokens are 'ddpat_' + a 22-character alphanumeric
# alias + '_' + a 36-character alphanumeric secret-and-checksum (65 total).
# The width comes from Datadog's own CloudFormation quickstart, whose APPKey
# AllowedPattern accepts ddpat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{36} (the same
# AllowedPattern that sourced datadog_app_key_ddapp); Datadog's PAT docs
# describe the ddpat_<alias>_<secret><checksum> structure.
#
# Guards refuse [A-Za-z0-9_] on both sides. The six-character literal prefix
# plus a fixed composite layout is self-identifying: confidence_base 0.95.
# Severity critical: a PAT carries the creating user's API and application
# permissions.

DATADOG_PERSONAL_ACCESS_TOKEN = SecretPattern(
    id="datadog_personal_access_token",
    name="Datadog Personal Access Token (ddpat_ prefixed)",
    description=(
        "Datadog personal access token — the literal 'ddpat_' prefix, a"
        " 22-character alphanumeric alias, '_' and a 36-character alphanumeric"
        " secret with checksum. Calls the Datadog API with the creating user's"
        " permissions, in place of an API key + application key pair."
    ),
    provider="datadog",
    severity="critical",
    # Layout and widths per the APPKey AllowedPattern in Datadog's own
    # CloudFormation quickstart (aws_quickstart/main_extended_workflow.yaml);
    # structure per https://docs.datadoghq.com/account_management/personal-access-tokens/
    # Source: https://github.com/DataDog/cloudformation-template/blob/master/aws_quickstart/main_extended_workflow.yaml
    regex=re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>ddpat_[A-Za-z0-9]{22}_[A-Za-z0-9]{36})"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # 'ddpat_' prefix + fixed composite layout carry the precision
    context_keywords=[
        "datadog",
        "DD_APP_KEY",
        "DD_PAT",
        "DATADOG_PAT",
        "DD-APPLICATION-KEY",
        "personal_access_token",
    ],
    known_test_values={
        # Single-character masks — how redacted configs render this token.
        # Built by concatenation so no contiguous key-shaped literal sits in
        # source.
        "dd" + "pat_" + fill * 22 + "_" + fill * 36
        for fill in ("x", "X", "0", "a")
    },
    recommendation=(
        "Revoke this personal access token in Datadog (Personal Settings >"
        " Access Tokens) and create a replacement with the narrowest scopes"
        " needed, then update every integration, Terraform provider or CI"
        " secret that uses it. Review the audit trail for unexpected API"
        " activity under the token owner's identity."
    ),
    tags=["monitoring", "datadog"],
)


register(
    SLACK_BOT_TOKEN,
    SLACK_USER_TOKEN,
    SLACK_WEBHOOK_URL,
    SLACK_APP_TOKEN,
    SLACK_CONFIG_ACCESS_TOKEN,
    SLACK_CONFIG_REFRESH_TOKEN,
    SLACK_LEGACY_BOT_TOKEN,
    SLACK_LEGACY_WORKSPACE_TOKEN,
    SLACK_LEGACY_USER_TOKEN,
    SLACK_SESSION_COOKIE,
    SLACK_SESSION_TOKEN,
    TWILIO_ACCOUNT_SID,
    TWILIO_AUTH_TOKEN,
    SENDGRID_API_KEY,
    ONESIGNAL_REST_API_KEY,
    MAILGUN_API_KEY,
    MAILGUN_PUB_KEY,
    MAILGUN_SIGNING_KEY,
    DISCORD_BOT_TOKEN,
    TELEGRAM_BOT_TOKEN,
    NEWRELIC_ADMIN_API_KEY,
    NEWRELIC_INSIGHTS_KEY,
    NEWRELIC_USER_API_KEY,
    # 2026-10-26 — New Relic REST API key (NRRA- + 42 hex).
    NEWRELIC_REST_API_KEY,
    GRAFANA_API_KEY,
    # 2026-10-26 — Grafana legacy API key (base64 JSON, 'eyJrIjoi'...'LCJuIjoi').
    GRAFANA_LEGACY_API_KEY,
    LINEAR_API_KEY,
    NOTION_API_KEY,
    SENTRY_ORG_TOKEN,
    SENTRY_USER_TOKEN,
    DATADOG_API_KEY,
    DATADOG_APP_KEY,
    PAGERDUTY_API_KEY,
    FIGMA_PAT,
    AUTH0_MANAGEMENT_TOKEN,
    DISCORD_WEBHOOK_URL,
    TEAMS_WEBHOOK_URL,
    MATTERMOST_TOKEN,
    INTERCOM_ACCESS_TOKEN,
    MESSAGEBIRD_API_KEY,
    SENDBIRD_TOKEN,
    FRESHDESK_API_KEY,
    # Batch 7 — email providers (2026-06-18)
    MAILCHIMP_API_KEY,
    RESEND_API_KEY,
    BREVO_API_KEY,
    # Batch 8 — vendor-sourced patterns (2026-06-22)
    SENTRY_DSN,
    TWILIO_API_KEY,
    # Batch 12 — vendor-sourced patterns (2026-07-13)
    PLIVO_AUTH_ID,
    # 2026-07-25 — Klaviyo private API key (vendor sourced, pk_ + 34-hex, collision-guarded)
    KLAVIYO_PRIVATE_API_KEY,
    # 2026-07-27 — Lob API key (vendor sourced, label-gated against GoCardless/Stripe)
    LOB_API_KEY,
    # 2026-08-08 — Cal.com API key (vendor sourced, cal_live_ + 32-hex)
    CAL_COM_API_KEY,
    # 2026-08-12 — Rollbar project access token (vendor sourced, context-gated 32-hex)
    ROLLBAR_PROJECT_ACCESS_TOKEN,
    # 2026-08-17 — Honeycomb ingest key (vendor sourced, hc<region><keytype>_ + 58)
    HONEYCOMB_INGEST_KEY,
    # 2026-08-20 — GC Notify API key (vendor sourced, gcntfy- + name + 2 UUIDs)
    GC_NOTIFY_API_KEY,
    # 2026-08-23 — Ably API key (vendor sourced, prefixless
    # appID.keyID:secret composite anchored on the 43-character
    # base64url 256-bit secret)
    ABLY_API_KEY,
    # 2026-08-31 — Grafana Cloud access-policy token ('glc_' + base64 of a
    # JSON envelope), sibling of the 'glsa_' service-account token.
    GRAFANA_CLOUD_API_TOKEN,
    # 2026-09-05 — New Relic license (ingest) key: the registry's only
    # SUFFIX-anchored New Relic pattern (6 alnum + 30 hex + 'NRAL'), disjoint
    # from the prefixed NRAK-/NRAA-/NRII- keys above.
    NEWRELIC_LICENSE_KEY,
    # 2026-09-14 — Nylas v3 API key ('nyk_v0_' + 64 alnum; prefix from the
    # vendor's own CLI/SDK docs, width measured on independent public samples).
    NYLAS_API_KEY,
    # 2026-09-30 — Matrix Synapse access / refresh token ('syt_' / 'syr_' +
    # base64 localpart + '_' + 20 letters + '_' + 6 base62; format per the
    # vendor's own Synapse generate_access_token).
    MATRIX_SYNAPSE_ACCESS_TOKEN,
    # 2026-09-14 — Notion's current 'ntn_' token (11 digits + 33-37 alnum;
    # the legacy 'secret_' form stays NOTION_API_KEY) and the Power Automate /
    # Logic Apps HTTP-trigger SAS URL (whole-URL secret, like Slack / Teams).
    NOTION_API_TOKEN_NTN,
    POWER_AUTOMATE_WEBHOOK_SAS_URL,
    # 2026-10-06 — Miro OAuth access / refresh token (base64 header of
    # {"miro.origin":"<region>"} + '_' + base64url tail; shape per the
    # vendor's own API-reference response example).
    MIRO_OAUTH_ACCESS_TOKEN,
    # 2026-10-12 — Datadog identifiable application key ('ddapp_' + 34
    # [A-Za-z0-9_]; format per Datadog's own agent validator / scrubber).
    DATADOG_APP_KEY_DDAPP,
    # 2026-10-15 — MailerSend API token ('mlsn.' + 64 lowercase hex; prefix
    # from the vendor's own CLI docs, width measured on public samples).
    MAILERSEND_API_TOKEN,
    # 2026-11-02 — Liveblocks secret key ('sk_prod_' + 64 base64url; prefix per
    # the vendor's own auth docs, width measured; 'sk_dev_' not matched).
    LIVEBLOCKS_SECRET_KEY,
    # 2026-11-05 — ntfy access token ('tk_' + 29 lowercase alnum = 32 chars;
    # prefix, width and alphabet per the vendor's own generator and docs).
    NTFY_ACCESS_TOKEN,
    # 2026-11-09 — PubNub keyset secret key ('sec-c-' + 48 base64 = 54 chars;
    # prefix per the vendor's own SDKs; 'pub-c-' / 'sub-c-' not matched).
    PUBNUB_SECRET_KEY,
    # 2026-11-10 — SMTP2GO API key ('api-' + 32 alnum; format per the vendor's
    # own Go SDK validator; context-gated on an SMTP2GO label).
    SMTP2GO_API_KEY,
    # 2026-12-09 — WeCom (WeChat Work) group robot webhook URL (whole-URL
    # secret on qyapi.weixin.qq.com, like Slack / Teams; format per the
    # vendor's own group-robot docs).
    WECOM_WEBHOOK_URL,
    # 2026-12-15 — Lark / Feishu custom bot webhook URL (whole-URL secret on
    # open.feishu.cn / open.larksuite.com, like Slack / WeCom; format per the
    # vendor's own custom-bot docs).
    LARK_WEBHOOK_URL,
    # 2026-12-16 — DingTalk custom robot webhook URL (whole-URL secret on
    # oapi.dingtalk.com/robot/send, like Slack / WeCom / Lark; format per the
    # vendor's own custom-robot docs, token width measured).
    DINGTALK_WEBHOOK_URL,
    # 2026-12-17 — Documenso API token ('api_' + 16 base36; format per the
    # vendor's own generator; context-gated on a 'documenso' label).
    DOCUMENSO_API_TOKEN,
    # 2026-12-19 — Coralogix team API key ('cxtp_' + 20-64 [A-Za-z0-9_-];
    # prefix per the vendor's own CLI constant, charset and floor per the
    # vendor's own key-shape regex; 'cxup_' personal keys not matched).
    CORALOGIX_TEAM_API_KEY,
    # 2026-12-20 — Coralogix personal API key ('cxup_' + 20-64 [A-Za-z0-9_-];
    # prefix per the vendor's own CLI source comment, charset and floor per
    # the vendor's own key-shape regex).
    CORALOGIX_PERSONAL_API_KEY,
    # 2026-12-21 — Datadog personal access token ('ddpat_' + 22 alphanumeric
    # + '_' + 36 alphanumeric; per the vendor's own CloudFormation
    # AllowedPattern).
    DATADOG_PERSONAL_ACCESS_TOKEN,
)
