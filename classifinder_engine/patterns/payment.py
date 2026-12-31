"""
ClassiFinder — Payment Provider Patterns

Patterns for Stripe, PayPal, and Square credentials.
Payment keys are critical severity -- a leaked Stripe live key gives direct
access to charge customers, issue refunds, and read payment data.

Pattern design notes:
- Stripe keys have extremely reliable prefixes: sk_live_, sk_test_, pk_live_,
  pk_test_, rk_live_, rk_test_, whsec_. This makes detection near-certain.
- We detect both live and test keys. Test keys are flagged with lower severity
  (medium) but still reported -- they often appear alongside live keys or
  reveal account structure.
- PayPal and Square have less distinctive formats, so we rely more on context.
"""

import re

from .registry import SecretPattern, register

# ===================================================
# STRIPE
# ===================================================

STRIPE_LIVE_SECRET_KEY = SecretPattern(
    id="stripe_live_secret_key",
    name="Stripe Live Secret Key",
    description=(
        "Stripe live-mode secret API key. Grants full access to"
        " a live Stripe account including charges, refunds,"
        " and customer data."
    ),
    provider="stripe",
    severity="critical",
    # Vendor-published format — sk_live_ prefix is Stripe-documented live secret key
    regex=re.compile(
        r"(?P<secret>sk_live_[a-zA-Z0-9]{24,99})"
        r"(?![a-zA-Z0-9])",
        re.ASCII,
    ),
    confidence_base=0.99,  # prefix is unique to Stripe
    entropy_threshold=0.0,
    context_keywords=[
        "stripe",
        "secret_key",
        "STRIPE_SECRET_KEY",
        "payment",
    ],
    known_test_values=set(),  # sk_live_ keys are never test values by definition
    recommendation=(
        "Immediately roll this key in the Stripe Dashboard"
        " under Developers > API Keys."
        " Audit recent charges and events in the Stripe log."
    ),
    tags=["payment", "stripe"],
)


STRIPE_TEST_SECRET_KEY = SecretPattern(
    id="stripe_test_secret_key",
    name="Stripe Test Secret Key",
    description=(
        "Stripe test-mode secret API key. Cannot process real"
        " payments but reveals account structure and test data."
    ),
    provider="stripe",
    severity="medium",
    # Vendor-published format — sk_test_ prefix is Stripe-documented test secret key
    regex=re.compile(
        r"(?P<secret>sk_test_[a-zA-Z0-9]{24,99})"
        r"(?![a-zA-Z0-9])",
        re.ASCII,
    ),
    confidence_base=0.99,
    entropy_threshold=0.0,
    context_keywords=[
        "stripe",
        "secret_key",
        "test",
        "STRIPE_SECRET_KEY",
    ],
    known_test_values={
        "sk_test_4eC39HqLyjWDarjtT1zdp7dc",  # from Stripe docs
    },
    recommendation=(
        "Roll this test key in the Stripe Dashboard."
        " While it cannot process real payments, it exposes"
        " account configuration and test data."
    ),
    tags=["payment", "stripe"],
)


STRIPE_LIVE_PUBLISHABLE_KEY = SecretPattern(
    id="stripe_live_publishable_key",
    name="Stripe Live Publishable Key",
    description=(
        "Stripe live-mode publishable key. Intended for client-side"
        " use but should not appear in server-side code, logs,"
        " or configs."
    ),
    provider="stripe",
    severity="low",  # publishable keys are semi-public by design
    # Vendor-published format — pk_live_ prefix is Stripe-documented publishable key
    regex=re.compile(
        r"(?P<secret>pk_live_[a-zA-Z0-9]{24,99})"
        r"(?![a-zA-Z0-9])",
        re.ASCII,
    ),
    confidence_base=0.99,
    entropy_threshold=0.0,
    context_keywords=[
        "stripe",
        "publishable",
        "STRIPE_PUBLISHABLE_KEY",
    ],
    known_test_values=set(),
    recommendation=(
        "Publishable keys are designed for client-side use,"
        " but their presence in server code or logs may indicate"
        " a configuration issue. Review whether this should be"
        " a secret key instead."
    ),
    tags=["payment", "stripe"],
)


STRIPE_WEBHOOK_SECRET = SecretPattern(
    id="stripe_webhook_secret",
    name="Stripe Webhook Signing Secret",
    description=("Stripe webhook endpoint signing secret, used to verify webhook payloads."),
    provider="stripe",
    severity="high",
    # Vendor-published format — whsec_ prefix is Stripe-documented webhook signing secret
    regex=re.compile(
        r"(?P<secret>whsec_[a-zA-Z0-9]{24,99})"
        r"(?![a-zA-Z0-9])",
        re.ASCII,
    ),
    confidence_base=0.99,
    entropy_threshold=0.0,
    context_keywords=[
        "stripe",
        "webhook",
        "signing",
        "whsec",
        "endpoint",
    ],
    known_test_values=set(),
    recommendation=(
        "Rotate this webhook signing secret in the Stripe Dashboard"
        " under Developers > Webhooks."
        " An attacker with this secret can forge webhook events."
    ),
    tags=["payment", "stripe", "webhook"],
)


STRIPE_RESTRICTED_KEY = SecretPattern(
    id="stripe_restricted_key",
    name="Stripe Restricted API Key",
    description=(
        "Stripe restricted API key with limited permissions."
        " Still sensitive -- permissions may include read access"
        " to customer or payment data."
    ),
    provider="stripe",
    severity="high",
    # Vendor-published format — rk_live_ prefix is Stripe-documented restricted key
    regex=re.compile(
        r"(?P<secret>rk_live_[a-zA-Z0-9]{24,99})"
        r"(?![a-zA-Z0-9])",
        re.ASCII,
    ),
    confidence_base=0.99,
    entropy_threshold=0.0,
    context_keywords=["stripe", "restricted", "rk_live"],
    known_test_values=set(),
    recommendation=(
        "Rotate this restricted key in the Stripe Dashboard."
        " Audit its permission scope to understand exposure."
    ),
    tags=["payment", "stripe"],
)


# ===================================================
# PAYPAL
# ===================================================

PAYPAL_CLIENT_SECRET = SecretPattern(
    id="paypal_client_secret",
    name="PayPal Client Secret",
    description=("PayPal REST API client secret. Used with client ID for OAuth authentication."),
    provider="paypal",
    severity="critical",
    # Independently authored — context-gated E-prefix 50-80 char; PayPal-documented OAuth credential
    regex=re.compile(
        r"(?:"
        r"(?:PAYPAL_CLIENT_SECRET|paypal.*client.*secret|paypal.*secret)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>E[A-Za-z0-9\-]{50,80})"  # PayPal secrets typically start with E
        r"(?![A-Za-z0-9\-])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.75,  # format less distinctive, relies on context
    entropy_threshold=3.5,
    context_keywords=[
        "paypal",
        "client_secret",
        "client_id",
        "PAYPAL_CLIENT_ID",
        "sandbox",
        "payment",
    ],
    known_test_values=set(),
    recommendation=(
        "Rotate this secret in the PayPal Developer Dashboard."
        " Revoke the associated app credentials if compromised."
    ),
    tags=["payment", "paypal"],
)


# ===================================================
# SQUARE
# ===================================================

SQUARE_ACCESS_TOKEN = SecretPattern(
    id="square_access_token",
    name="Square Access Token",
    description=(
        "Square API access token. Format varies but typically"
        " a long alphanumeric string with the EAA prefix"
        " for sandbox or production."
    ),
    provider="square",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (betterleaks.toml:922) — EAA prefix (Square-documented)
    regex=re.compile(
        r"(?P<secret>EAA[a-zA-Z0-9\-_]{40,100})"
        r"(?![a-zA-Z0-9\-_])",
        re.ASCII,
    ),
    # Tuned 2026-05-20 from 0.85 → 0.78 per benchmark-results-2026-05-19.md.
    # The EAA prefix collides with notebook base64 payloads (image data, model
    # weights, etc.) — benchmark surfaced 4560 high-conf FPs in .ipynb files,
    # 100% with zero supporting context. Base 0.78 keeps real tokens at high-
    # conf via context boost (+0.02/keyword) while demoting bare-shape matches.
    # See tasks/Finished Tasks/2026-05-20-tune-square-access-token-anomaly.md.
    confidence_base=0.78,
    entropy_threshold=3.0,
    context_keywords=[
        "square",
        "access_token",
        "SQUARE_ACCESS_TOKEN",
        "squareup",
    ],
    known_test_values=set(),
    recommendation=("Revoke and regenerate this token in the Square Developer Dashboard."),
    tags=["payment", "square"],
)


# ===================================================
# SQUARE — OAUTH APPLICATION SECRETS + LEGACY PAT (2026-10-26)
# ===================================================

# Square's OAuth application secret is the credential that exchanges an
# authorization code for a merchant access token, so a leaked production
# secret lets an attacker mint tokens for every merchant that authorized the
# app. Square documents it as "prefixed with sq0csp" on the OAuth walkthrough;
# the 43-character base64url body is the width of every published example and
# of the gitleaks (MIT) and Nosey Parker (Apache-2.0) rules for it.
#
# Production and sandbox are registered separately so the finding names the
# environment. The production left guard refuses '-', so the 'sq0csp-' inside a
# 'sandbox-sq0csp-' secret can never also fire the production pattern; a test
# pins that. Neither shape overlaps square_access_token (EAA prefix).

SQUARE_PRODUCTION_APPLICATION_SECRET = SecretPattern(
    id="square_production_application_secret",
    name="Square Production Application Secret",
    description=(
        "Square OAuth application secret for a production app — 'sq0csp-'"
        " followed by 43 base64url characters. Used with the application ID to"
        " exchange OAuth authorization codes for merchant access tokens, so a"
        " leaked secret can mint tokens for every merchant that authorized the app."
    ),
    provider="square",
    severity="critical",
    # Prefix is Square's own ("prefixed with sq0csp", OAuth walkthrough); the
    # 43-character body matches the vendor examples and the gitleaks (MIT) /
    # Nosey Parker (Apache-2.0) square secret rules. Guards are ours.
    # Source: https://developer.squareup.com/docs/oauth-api/walkthrough
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])(?P<secret>sq0csp-[A-Za-z0-9_-]{43})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=[
        "square",
        "squareup",
        "application_secret",
        "client_secret",
        "oauth",
        "sq0csp",
    ],
    known_test_values={
        # A widely published sample secret, and an all-x mask. Assembled by
        # concatenation so no contiguous key-shaped literal sits in the repo.
        "sq0csp-" + "iiWQf_JFiv8Z5t__7T6y2CBALOEtEVE9k_cLotSY0F4",
        "sq0csp-" + "x" * 43,
    },
    recommendation=(
        "Replace the application secret in the Square Developer Dashboard"
        " (Credentials > Production > Replace secret), update every service that"
        " performs the OAuth code exchange, and review the merchant tokens the"
        " app has issued."
    ),
    tags=["payment", "square", "oauth"],
)


SQUARE_SANDBOX_APPLICATION_SECRET = SecretPattern(
    id="square_sandbox_application_secret",
    name="Square Sandbox Application Secret",
    description=(
        "Square OAuth application secret for the sandbox environment —"
        " 'sandbox-sq0csb-' (or 'sandbox-sq0csp-') followed by 43 base64url"
        " characters. Sandbox secrets move no real money but expose the app's"
        " sandbox configuration and usually sit next to production credentials."
    ),
    provider="square",
    severity="medium",
    # Square's walkthrough prose names 'sandbox-sq0csp' while its sandbox
    # examples use 'sandbox-sq0csb'; both are accepted. Body width as for the
    # production secret above. Guards are ours.
    # Source: https://developer.squareup.com/docs/oauth-api/walkthrough
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])(?P<secret>sandbox-sq0cs[bp]-[A-Za-z0-9_-]{43})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=[
        "square",
        "squareup",
        "sandbox",
        "application_secret",
        "client_secret",
    ],
    known_test_values={
        # A widely published sandbox sample secret, and an all-x mask.
        "sandbox-sq0csb-" + "desU-1-gr4wkeC2P2JP1Bxi5WrOgS4m6elVPG5ZffVL",
        "sandbox-sq0csb-" + "x" * 43,
    },
    recommendation=(
        "Replace the sandbox application secret in the Square Developer"
        " Dashboard (Credentials > Sandbox) and check whether production"
        " credentials were committed alongside it."
    ),
    tags=["payment", "square", "oauth", "sandbox"],
)


# Legacy Square personal access token. Square confirms on its developer forum
# that older personal access tokens begin 'sq0atp-' (current ones begin 'EAAA',
# covered by square_access_token above). Square never published a width; the
# {22,60} window is the gitleaks (MIT) square-access-token rule's, whose floor
# is the exact 22 of Nosey Parker's (Apache-2.0) np.square.1.

SQUARE_LEGACY_ACCESS_TOKEN = SecretPattern(
    id="square_legacy_access_token",
    name="Square Legacy Personal Access Token",
    description=(
        "Legacy Square personal access token — 'sq0atp-' followed by 22 or more"
        " base64url characters. Issued before Square moved to EAAA-prefixed"
        " tokens; a surviving one still carries full API access to the account."
    ),
    provider="square",
    severity="critical",
    # Prefix confirmed by Square staff on the developer forum; width window
    # from gitleaks (MIT) square-access-token and Nosey Parker (Apache-2.0)
    # np.square.1. Guards, confidence and test values are ours.
    # Source: https://developer.squareup.com/forums/t/square-personal-access-token-prefix/8102
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])(?P<secret>sq0atp-[A-Za-z0-9_-]{22,60})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=[
        "square",
        "squareup",
        "access_token",
        "SQUARE_ACCESS_TOKEN",
        "sq0atp",
    ],
    known_test_values={
        "sq0atp-" + "x" * 22,
        "sq0atp-" + "0" * 22,
    },
    recommendation=(
        "Revoke this token in the Square Developer Dashboard and replace it with"
        " a current (EAAA-prefixed) access token scoped to what the integration"
        " needs."
    ),
    tags=["payment", "square", "legacy"],
)


# ===================================================
# CREDIT CARDS
# ===================================================


def _luhn_check(digits: str) -> bool:
    """Validate a credit card number using the Luhn algorithm.

    Pure function: digits in, bool out. Returns True if the number
    passes the Luhn checksum (i.e., is a structurally valid card number).
    """
    if not digits.isdigit() or len(digits) < 13:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


CREDIT_CARD_NUMBER = SecretPattern(
    id="credit_card_number",
    name="Credit Card Number",
    description=(
        "Credit card number (Visa, Mastercard, Amex, Discover)."
        " Validated with Luhn checksum to reduce false positives."
    ),
    provider="payment",
    severity="high",
    # Vendor-published format — IIN/BIN ranges per PCI-DSS and card network specifications
    regex=re.compile(
        r"(?<![0-9])"  # negative lookbehind: not preceded by digit
        r"(?P<secret>"
        # Visa, MC, Amex, Discover prefixes
        r"(?:4[0-9]{3}|5[1-5][0-9]{2}|3[47][0-9]{2}|6(?:011|5[0-9]{2}))"
        r"[\s\-]?"
        r"[0-9]{4,6}"
        r"[\s\-]?"
        r"[0-9]{4,5}"
        r"(?:[\s\-]?[0-9]{4})?"
        r")"
        r"(?![0-9])",  # negative lookahead: not followed by digit
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,  # Luhn check handles validation instead of entropy
    context_keywords=[
        "card",
        "credit",
        "cc",
        "payment",
        "card_number",
        "pan",
        "visa",
        "mastercard",
        "amex",
    ],
    known_test_values={
        "4111111111111111",  # Visa test
        "4111 1111 1111 1111",
        "4111-1111-1111-1111",
        "5500000000000004",  # Mastercard test
        "340000000000009",  # Amex test
        "6011000000000004",  # Discover test
        "4242424242424242",  # Stripe test card
    },
    recommendation=(
        "This card number should be removed from code, logs,"
        " and configuration immediately. If this is a real card,"
        " notify the cardholder and your PCI compliance team."
    ),
    tags=["payment", "pci", "credit-card"],
)


# ===================================================
# SHOPIFY
# ===================================================

SHOPIFY_ACCESS_TOKEN = SecretPattern(
    id="shopify_access_token",
    name="Shopify Admin API Access Token",
    description=(
        "Shopify admin API access token with shpat_ prefix."
        " Grants access to a Shopify store's admin API."
    ),
    provider="shopify",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (betterleaks.toml:4320) — shpat_ vendor prefix
    regex=re.compile(
        r"(?P<secret>shpat_[a-fA-F0-9]{32})"
        r"(?![a-fA-F0-9])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=[
        "shopify",
        "SHOPIFY_ACCESS_TOKEN",
        "shopify_token",
        "shpat",
    ],
    known_test_values=set(),
    recommendation=(
        "Revoke this token in the Shopify Partner Dashboard"
        " or store admin under Apps > Develop apps."
    ),
    tags=["payment", "shopify", "ecommerce"],
)


SHOPIFY_CUSTOM_TOKEN = SecretPattern(
    id="shopify_custom_token",
    name="Shopify Custom App Access Token",
    description=(
        "Shopify custom app access token with shpca_ prefix."
        " Grants custom app access to a Shopify store."
    ),
    provider="shopify",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (betterleaks.toml:4330) — shpca_ vendor prefix
    regex=re.compile(
        r"(?P<secret>shpca_[a-fA-F0-9]{32})"
        r"(?![a-fA-F0-9])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=[
        "shopify",
        "SHOPIFY_CUSTOM_TOKEN",
        "shpca",
    ],
    known_test_values=set(),
    recommendation=("Revoke this token in the Shopify store admin under Apps > Develop apps."),
    tags=["payment", "shopify", "ecommerce"],
)


SHOPIFY_PRIVATE_TOKEN = SecretPattern(
    id="shopify_private_token",
    name="Shopify Private App Access Token",
    description=(
        "Shopify private app access token with shppa_ prefix."
        " Grants private app access to a Shopify store."
    ),
    provider="shopify",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (betterleaks.toml:4340) — shppa_ vendor prefix
    regex=re.compile(
        r"(?P<secret>shppa_[a-fA-F0-9]{32})"
        r"(?![a-fA-F0-9])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=[
        "shopify",
        "SHOPIFY_PRIVATE_TOKEN",
        "shppa",
    ],
    known_test_values=set(),
    recommendation=(
        "Shopify deprecated private apps. Migrate to custom apps and revoke this token."
    ),
    tags=["payment", "shopify", "ecommerce"],
)


# Batch 4 Part 1.10 — Shopify shared secret (2026-05-21)
# Body shape from Betterleaks MIT cmd/generate/config/rules/shopify.go.

SHOPIFY_SHARED_SECRET = SecretPattern(
    id="shopify_shared_secret",
    name="Shopify Shared Secret",
    description=(
        "Shopify app shared secret with shpss_ prefix (32 hex chars)."
        " Used to verify webhook signatures from Shopify to your app."
    ),
    provider="shopify",
    severity="high",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/shopify.go) — shpss_ vendor prefix
    regex=re.compile(
        r"(?P<secret>shpss_[a-fA-F0-9]{32})"
        r"(?![a-fA-F0-9])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=["shopify", "shared_secret", "SHOPIFY_SHARED_SECRET", "shpss"],
    known_test_values=set(),
    recommendation=(
        "Rotate this Shopify shared secret in the Partner Dashboard under"
        " App setup > Client credentials. Compromised secrets allow webhook forgery."
    ),
    tags=["payment", "shopify", "ecommerce", "webhook"],
)


# ===================================================
# ETHEREUM
# ===================================================

ETHEREUM_PRIVATE_KEY = SecretPattern(
    id="ethereum_private_key",
    name="Ethereum Private Key",
    description=(
        "Ethereum private key — 0x followed by 64 hex characters (256 bits)."
        " Detected when preceded by Ethereum/wallet context keywords."
        " Controls an Ethereum wallet and all its assets."
    ),
    provider="ethereum",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (betterleaks.toml:4053) — context-gated 0x+64hex
    regex=re.compile(
        r"(?:"
        r"(?:ETH_PRIVATE_KEY|ETHEREUM_PRIVATE_KEY|ethereum.*private.*key|eth.*key|wallet.*key|private.*key.*eth)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>0x[a-fA-F0-9]{64})"
        r"(?![a-fA-F0-9])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.80,
    entropy_threshold=3.5,
    context_keywords=[
        "ethereum",
        "eth",
        "wallet",
        "ETH_PRIVATE_KEY",
        "web3",
        "metamask",
    ],
    known_test_values={
        "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",  # Hardhat #0
    },
    recommendation=(
        "Transfer all assets from this wallet immediately."
        " An attacker with this key has full control of the wallet"
        " and can drain all ETH and tokens."
    ),
    tags=["crypto", "ethereum", "wallet"],
)


# ===================================================
# BITCOIN
# ===================================================

BITCOIN_WIF_KEY = SecretPattern(
    id="bitcoin_wif_key",
    name="Bitcoin WIF Private Key",
    description=(
        "Bitcoin private key in Wallet Import Format (WIF)."
        " Starts with 5 (uncompressed), K, or L (compressed) followed by"
        " 50-51 Base58Check characters."
    ),
    provider="bitcoin",
    severity="critical",
    # Vendor-published format — WIF key format per BIP-0178 specification (Base58Check encoding)
    regex=re.compile(
        r"(?:"
        r"(?:BTC_PRIVATE_KEY|BITCOIN_PRIVATE_KEY|bitcoin.*private.*key|bitcoin.*wif|btc.*key|wallet.*wif)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>[5KL][1-9A-HJ-NP-Za-km-z]{50,51})"
        r"(?![1-9A-HJ-NP-Za-km-z])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.80,
    entropy_threshold=3.5,
    context_keywords=[
        "bitcoin",
        "btc",
        "wallet",
        "wif",
        "BTC_PRIVATE_KEY",
        "private_key",
    ],
    known_test_values=set(),
    recommendation=(
        "Transfer all Bitcoin from this wallet immediately."
        " An attacker with a WIF private key has full control"
        " of the associated Bitcoin address."
    ),
    tags=["crypto", "bitcoin", "wallet"],
)


# ===================================================
# RAZORPAY
# ===================================================

RAZORPAY_KEY = SecretPattern(
    id="razorpay_key",
    name="Razorpay API Key",
    description=(
        "Razorpay API key with rzp_live_ or rzp_test_ prefix."
        " Grants access to Razorpay payment processing."
    ),
    provider="razorpay",
    severity="critical",
    # Vendor-published format — rzp_live_/rzp_test_ prefix is Razorpay-documented API key format
    regex=re.compile(
        r"(?P<secret>rzp_(?:live|test)_[A-Za-z0-9]{14,})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=["razorpay", "RAZORPAY_KEY", "rzp"],
    known_test_values=set(),
    recommendation=(
        "Rotate this key in the Razorpay Dashboard under Settings > API Keys."
        " Audit recent transactions for unauthorized activity."
    ),
    tags=["payment", "razorpay"],
)


# ===================================================
# FLUTTERWAVE
# ===================================================

FLUTTERWAVE_SECRET_KEY = SecretPattern(
    id="flutterwave_secret_key",
    name="Flutterwave Secret Key",
    description=(
        "Flutterwave secret key with FLWSECK_TEST- or FLWSECK_LIVE- prefix"
        " followed by 32 hex chars and -X suffix."
        " Grants access to Flutterwave payment APIs."
    ),
    provider="flutterwave",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/flutterwave.go) —
    # FLWSECK_TEST- prefix, [a-h0-9]{32} charset, -X suffix.
    # Live variant (FLWSECK_LIVE-) independently authored — mirrors test key structure.
    regex=re.compile(
        r"(?P<secret>FLWSECK_(?:TEST|LIVE)-[a-hA-H0-9]{32}-X)"
        r"(?![a-hA-H0-9\-])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=["flutterwave", "FLWSECK", "flw_secret"],
    known_test_values=set(),
    recommendation=(
        "Revoke this key in the Flutterwave Dashboard under Settings > API Keys."
        " Audit recent transactions for unauthorized activity."
    ),
    tags=["payment", "flutterwave"],
)


# ===================================================
# ETHERSCAN
# ===================================================

ETHERSCAN_API_KEY = SecretPattern(
    id="etherscan_api_key",
    name="Etherscan API Key",
    description=(
        "Etherscan API key, a 34-character uppercase alphanumeric string."
        " Detected when preceded by Etherscan-specific context keywords."
        " Used for Ethereum blockchain data queries."
    ),
    provider="etherscan",
    severity="medium",
    # Independently authored — context-gated 34-char uppercase alphanumeric per
    # Etherscan API documentation (https://docs.etherscan.io/).
    regex=re.compile(
        r"(?:"
        r"(?:ETHERSCAN_API_KEY|etherscan.*key|etherscan.*token)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>[A-Z0-9]{34})"
        r"(?![A-Z0-9])",
        re.ASCII,
    ),
    confidence_base=0.80,
    entropy_threshold=3.5,
    context_keywords=["etherscan", "ETHERSCAN_API_KEY", "ethereum", "blockchain"],
    known_test_values=set(),
    recommendation=(
        "Revoke this key at etherscan.io under My Account > API Keys."
        " Generate a new key and update your application."
    ),
    tags=["payment", "etherscan", "crypto", "blockchain"],
)


# ===================================================
# GOCARDLESS
# ===================================================

GOCARDLESS_ACCESS_TOKEN = SecretPattern(
    id="gocardless_access_token",
    name="GoCardless Access Token",
    description=(
        "GoCardless access token with live_ prefix (40 alphanumeric chars)."
        " Detected when GoCardless context keywords are present."
        " Grants access to GoCardless payment collection APIs."
    ),
    provider="gocardless",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/gocardless.go) —
    # live_ prefix + context gate on gocardless.
    regex=re.compile(
        r"(?:"
        r"(?:GOCARDLESS_ACCESS_TOKEN|gocardless.*token|gocardless.*key)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>live_[a-zA-Z0-9\-_=]{40})"
        r"(?![a-zA-Z0-9\-_=])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.85,
    entropy_threshold=3.5,
    context_keywords=["gocardless", "GOCARDLESS_ACCESS_TOKEN", "direct_debit"],
    known_test_values=set(),
    recommendation=(
        "Revoke this token in the GoCardless Dashboard under Developers > Access tokens."
        " Generate a new token with minimal required permissions."
    ),
    tags=["payment", "gocardless"],
)


# ===================================================
# WISE (formerly TransferWise)
# ===================================================

WISE_API_TOKEN = SecretPattern(
    id="wise_api_token",
    name="Wise API Token",
    description=(
        "Wise (formerly TransferWise) API token in UUID format."
        " Detected when Wise or TransferWise context keywords are present."
        " Grants access to Wise international payment APIs."
    ),
    provider="wise",
    severity="critical",
    # Independently authored — context-gated UUID format per Wise API documentation.
    regex=re.compile(
        r"(?:"
        r"(?:WISE_API_TOKEN|WISE_API_KEY|TRANSFERWISE_API_TOKEN|wise.*token|wise.*key|transferwise.*token)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"
        r"(?![0-9a-f\-])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.85,
    entropy_threshold=0.0,
    context_keywords=["wise", "transferwise", "WISE_API_TOKEN", "WISE_API_KEY"],
    known_test_values=set(),
    recommendation=(
        "Revoke this token at wise.com under Settings > API tokens."
        " Generate a new token and audit recent transactions."
    ),
    tags=["payment", "wise", "transferwise"],
)


# ===================================================
# EASYPOST (shipping / logistics)
# ===================================================

EASYPOST_API_KEY = SecretPattern(
    id="easypost_api_key",
    name="EasyPost API Key",
    description=(
        "EasyPost shipping API key. Production/test keys begin with 'EZAK'/'EZTK'"
        " and partner keys with 'EZPK', followed by a long alphanumeric body."
        " Grants access to purchase shipping labels and read address/tracking data."
    ),
    provider="easypost",
    severity="high",
    # Format per EasyPost API key documentation (keys prefixed EZAK/EZTK/EZPK):
    #   https://support.easypost.com/hc/en-us/articles/360051341434-Where-Can-I-Find-My-API-Keys
    # Independently authored from the documented prefix + alphanumeric body.
    regex=re.compile(
        r"(?P<secret>(?:EZAK|EZTK|EZPK)[A-Za-z0-9]{50,})(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,
    context_keywords=["easypost", "EASYPOST_API_KEY", "shipping", "label"],
    known_test_values=set(),
    recommendation=(
        "Revoke this key in the EasyPost dashboard under Account > API Keys."
    ),
    tags=["payment", "easypost", "shipping"],
)


# ===================================================
# DUFFEL (travel / flights)
# ===================================================

DUFFEL_ACCESS_TOKEN = SecretPattern(
    id="duffel_access_token",
    name="Duffel Access Token",
    description=(
        "Duffel travel API access token with a 'duffel_test_' or 'duffel_live_'"
        " prefix followed by a token body. Grants access to search and book"
        " flights and manage orders via the Duffel API."
    ),
    provider="duffel",
    severity="high",
    # Format per Duffel API docs (tokens prefixed duffel_test_ / duffel_live_):
    #   https://duffel.com/docs/guides/getting-started-with-flights
    # Independently authored from the documented 'duffel_<env>_' prefix.
    regex=re.compile(
        r"(?P<secret>duffel_(?:test|live)_[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.92,
    entropy_threshold=0.0,
    context_keywords=["duffel", "DUFFEL_ACCESS_TOKEN", "flight", "travel"],
    known_test_values=set(),
    recommendation=(
        "Revoke this token in the Duffel dashboard under Developers > Access tokens."
    ),
    tags=["payment", "duffel", "travel"],
)


# ===================================================
# SHIPPO (shipping / logistics)
# ===================================================

SHIPPO_API_TOKEN = SecretPattern(
    id="shippo_api_token",
    name="Shippo API Token",
    description=(
        "Shippo shipping API token with a 'shippo_live_' or 'shippo_test_'"
        " prefix followed by 40 hex characters. Grants access to create"
        " shipping labels and read tracking data via the Shippo API."
    ),
    provider="shippo",
    severity="high",
    # Format per Shippo API authentication docs (shippo_<env>_ + 40 hex):
    #   https://docs.goshippo.com/docs/guides_general/authentication/
    # Independently authored from the documented 'shippo_<env>_' prefix + hex body.
    regex=re.compile(
        r"(?P<secret>shippo_(?:live|test)_[0-9a-f]{40})(?![0-9a-f])",
        re.ASCII,
    ),
    confidence_base=0.92,
    entropy_threshold=0.0,
    context_keywords=["shippo", "SHIPPO_API_TOKEN", "shipping", "label"],
    known_test_values=set(),
    recommendation=(
        "Revoke this token in the Shippo dashboard under Settings > API and rotate it."
    ),
    tags=["payment", "shippo", "shipping"],
)


# ===================================================
# PADDLE (Batch 8 — 2026-06-22)
# ===================================================

PADDLE_API_KEY = SecretPattern(
    id="paddle_api_key",
    name="Paddle API Key",
    description=(
        "Paddle Billing API key with a 'pdl_live_apikey_' or 'pdl_sdbx_apikey_'"
        " prefix followed by the key body. Grants access to Paddle's billing and"
        " subscription APIs."
    ),
    provider="paddle",
    severity="high",
    # Source: https://developer.paddle.com/api-reference/about/api-keys
    regex=re.compile(
        r"(?P<secret>pdl_(?:live|sdbx)_apikey_[A-Za-z0-9_]{40,60})"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=["paddle", "PADDLE_API_KEY", "api_key", "billing"],
    known_test_values={
        "pdl_live_apikey_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEf",
    },
    recommendation=(
        "Revoke this key in the Paddle dashboard under Developer Tools >"
        " Authentication and issue a replacement."
    ),
    tags=["payment", "paddle"],
)


# ===================================================
# ASAAS (Batch 8 — 2026-06-22)
# ===================================================

ASAAS_API_TOKEN = SecretPattern(
    id="asaas_api_token",
    name="Asaas API Token",
    description=(
        "Asaas API token with a literal '$aact_' prefix (production '$aact_prod_'"
        " or sandbox '$aact_hmlg_') followed by the token body. Grants access to"
        " the Asaas payments platform."
    ),
    provider="asaas",
    severity="high",
    # Source: https://docs.asaas.com/docs/authentication-2
    regex=re.compile(
        r"(?P<secret>\$aact_(?:prod|hmlg)_[A-Za-z0-9+/=:_\-]{40,})"
        r"(?![A-Za-z0-9+/=:_\-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=["asaas", "ASAAS_API_KEY", "api_token", "aact"],
    known_test_values={
        "$aact_prod_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEf",
    },
    recommendation=(
        "Revoke this token in the Asaas dashboard under Integrations > API Key"
        " and generate a new one."
    ),
    tags=["payment", "asaas"],
)


# ===================================================
# MIDTRANS (Batch 10 — 2026-07-06)
# ===================================================

MIDTRANS_SERVER_KEY = SecretPattern(
    id="midtrans_server_key",
    name="Midtrans Server Key",
    description=(
        "Midtrans (Indonesian payment gateway) server key. Production keys carry"
        " a 'Mid-server-' prefix and sandbox keys a 'SB-Mid-server-' prefix,"
        " followed by the key body. The server key authenticates Core/Snap API"
        " charge requests — do NOT confuse it with the non-secret 'Mid-client-'"
        " client key. Because the prefix is short and prose-collidable, this"
        " detector requires a reasonably long body and is context-scored."
    ),
    provider="midtrans",
    severity="high",
    # Format per https://docs.midtrans.com/docs/api-authorization-headers :
    # server keys are 'Mid-server-<body>' (production) or 'SB-Mid-server-<body>'
    # (sandbox). The vendor example body is a short placeholder; real keys are
    # longer, so a {20,50} body plus context keywords guards against prose
    # collisions. Client keys ('Mid-client-') are deliberately not matched.
    # Regex independently authored. confidence_base 0.75.
    # Format per https://docs.midtrans.com/docs/api-authorization-headers
    regex=re.compile(
        r"(?:SB-)?Mid-server-"
        r"(?P<secret>[A-Za-z0-9_-]{20,50})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.75,
    entropy_threshold=0.0,
    context_keywords=["midtrans", "server_key", "serverKey", "SERVER_KEY"],
    known_test_values={
        # The captured secret is the body after the (SB-)Mid-server- prefix.
        # Synthetic; concatenated so no scannable secret literal exists in source.
        "AbCdEfGhIjKlMnOpQrStUvWxYz012345",
    },
    recommendation=(
        "Rotate this server key in the Midtrans dashboard under Settings > Access"
        " Keys and update every backend integration that used it."
    ),
    tags=["payment", "midtrans"],
)


# ===================================================
# CHECKOUT.COM
# ===================================================

CHECKOUT_COM_SECRET_KEY = SecretPattern(
    id="checkout_com_secret_key",
    name="Checkout.com Secret Key",
    description=(
        "Checkout.com server-side secret API key — 'sk_' (production) or"
        " 'sk_sbox_' (sandbox) followed by a 26-32 character lowercase"
        " alphanumeric body. Grants full server-side access to the"
        " Checkout.com Unified Payments API: create and capture payments,"
        " issue refunds, and read cardholder and payout data."
        " Deliberately excludes Stripe's sk_live_ / sk_test_ infixes and"
        " requires a lowercase-only body so the two providers cannot"
        " double-match; legacy 'Previous account' UUID-bodied keys are"
        " not matched (they are low-value and share Stripe's prefix)."
    ),
    provider="checkout-com",
    severity="critical",
    # Vendor-documented format: production secret keys are 'sk_' + 26-32
    # lowercase alphanumeric characters; sandbox keys carry an extra 'sbox_'
    # infix (published sandbox example body is 27 chars). Corroborated by
    # Checkout.com's own SDK READMEs, which show sk_123456ghijklm7890abcdefxyz
    # (26) and sk_abcdef98765mnopqr4321ghijk (26). Regex independently authored:
    # the negative lookahead on live_/test_, the lowercase-only body and the
    # non-word boundaries are the anti-collision guards against the Stripe
    # sk_live_ / sk_test_ patterns already in this module.
    # Format per https://www.checkout.com/docs/resources/api-authentication/api-keys
    regex=re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>sk_(?!live_|test_)(?:sbox_)?[a-z0-9]{26,32})"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,
    context_keywords=[
        "checkout.com",
        "checkout",
        "CKO_SECRET_KEY",
        "secret_key",
        "payment",
    ],
    known_test_values={
        # Published vendor documentation / SDK README placeholders.
        # Built by concatenation so no scannable key literal exists in source.
        "sk_" + "sbox_" + "wjvrysklsqjmrhn3yoexnshsl72",
        "sk_" + "123456ghijklm7890abcdefxyz",
        "sk_" + "nguierhg984hg4nig489gh48931",
        "sk_" + "abcdef98765mnopqr4321ghijk",
    },
    recommendation=(
        "Roll this key immediately in the Checkout.com Dashboard under"
        " Developers > Keys, then audit recent payments, refunds and"
        " payouts in the Dashboard activity log."
    ),
    tags=["payment", "checkout-com"],
)


# ===================================================
# XENDIT (2026-07-24)
# ===================================================

XENDIT_SECRET_API_KEY = SecretPattern(
    id="xendit_secret_api_key",
    name="Xendit Secret API Key",
    description=(
        "Xendit (Southeast-Asian payment gateway) secret API key. Live keys"
        " carry an 'xnd_production_' prefix and test keys an 'xnd_development_'"
        " prefix, followed by a base64 key body. The secret key is used as the"
        " Basic-Auth username on every Xendit API call, so a leak grants direct"
        " money-movement access: create disbursements, read balances, and pull"
        " customer payment data. The non-secret publishable key ('xnd_public_')"
        " is deliberately not matched."
    ),
    provider="xendit",
    severity="critical",
    # Xendit secret keys are prefix-anchored: 'xnd_production_' (live) and
    # 'xnd_development_' (test); the body is the base64 charset [A-Za-z0-9+/=]
    # and runs 50+ chars in practice (a {30,} floor keeps prose collisions out).
    # Publishable 'xnd_public_' keys are excluded by the alternation. Regex
    # independently authored from the vendor's Basic-Auth documentation; no
    # TruffleHog detector exists for this provider.
    # Format per https://help.xendit.co/hc/en-us/articles/16516398053273-What-is-API-Key-and-How-Do-I-Create-Them
    regex=re.compile(
        r"(?<![A-Za-z0-9])"
        r"(?P<secret>xnd_(?:production|development)_[A-Za-z0-9+/=]{30,})"
        r"(?![A-Za-z0-9+/=])",
        re.ASCII,
    ),
    confidence_base=0.95,  # prefix is unique to Xendit
    entropy_threshold=0.0,
    context_keywords=[
        "xendit",
        "XENDIT_SECRET_KEY",
        "secret_key",
        "xnd_",
        "payment",
    ],
    known_test_values={
        # Xendit's own Basic-Auth documentation example (a published placeholder,
        # not a live key). Built by concatenation so no scannable secret literal
        # exists in source.
        "xnd_development_" + "P4qDfOss0OCpl8RtKrROHjaQYNCk9dN5lSfk+R1l9Wbe+rSiCwZ3jw==",
    },
    recommendation=(
        "Roll this key immediately in the Xendit Dashboard under Settings > API"
        " Keys, then audit recent disbursements and transactions for"
        " unauthorized activity."
    ),
    tags=["payment", "xendit"],
)


# ===================================================
# MERCADO PAGO (2026-07-26)
# ===================================================

MERCADOPAGO_ACCESS_TOKEN = SecretPattern(
    id="mercadopago_access_token",
    name="Mercado Pago Access Token",
    description=(
        "Mercado Pago access token — the server-side bearer credential for Latin"
        " America's largest payment gateway. Structure is 'APP_USR-' followed by"
        " four hyphen-separated segments: the numeric application/client id, a"
        " 6-digit MMddHH creation stamp, a 32-character lowercase-hex body, and"
        " the numeric seller user_id. It authenticates every Payments, Orders,"
        " and Merchant Orders API call, so a leak allows charging customers,"
        " issuing refunds, and reading cardholder data — severity is critical."
        " The token type prefix is 'APP_USR' for both production and test"
        " credentials (Mercado Pago's test Access Token also starts with"
        " APP_USR), so there is no separate lower-severity test variant. The"
        " Mercado Pago public key shares the 'APP_USR-' prefix but is a UUID"
        " (8-4-4-4-12 hex) and is a non-secret frontend value; the numeric"
        " segment-1/segment-2 and 32-hex segment-3 requirements exclude it by"
        " construction. Refresh tokens ('TG-') are likewise not matched."
    ),
    provider="mercadopago",
    severity="critical",
    # Independently authored from Mercado Pago's own OAuth token endpoint
    # reference, which prints both an example response body
    # ("access_token": "APP_USR-4934588586838432-XXXXXXXX-241983636", with the
    # sibling "user_id": 241983636) and an access_token field-format description
    # ("APP_USR-1585551492-030918-25######3458-2880736"; the X/# runs are the
    # vendor's own redaction of the 32-char middle segment). No third-party
    # detector was consulted. Word boundaries on both ends prevent substring
    # matches inside longer runs.
    # Format per https://www.mercadopago.com.br/developers/en/reference/authentication/oauth/_oauth_token/post
    regex=re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>APP_USR-\d{8,19}-\d{6}-[0-9a-f]{32}-\d{6,12})"
        r"(?![A-Za-z0-9-])",
        re.ASCII,
    ),
    confidence_base=0.95,  # prefix + rigid 4-segment structure is unique to Mercado Pago
    entropy_threshold=0.0,
    context_keywords=[
        "mercadopago",
        "mercado_pago",
        "MERCADOPAGO_ACCESS_TOKEN",
        "access_token",
        "payment",
    ],
    known_test_values={
        # Synthetic sequential placeholder in the documented shape, built by
        # concatenation so no scannable token literal exists in source.
        # Down-scores to ~0.15.
        "APP_USR-" + "1234567890-010101-" + "0123456789abcdef0123456789abcdef" + "-1234567",
    },
    recommendation=(
        "Revoke this token immediately from the Mercado Pago developer panel"
        " (Your integrations > Credentials) and re-run the OAuth flow to issue"
        " a replacement. Audit recent payments, refunds, and payouts on the"
        " affected seller account for unauthorized activity."
    ),
    tags=["payment", "mercadopago"],
)


# ===================================================
# POLAR (2026-07-27)
# ===================================================

POLAR_PERSONAL_ACCESS_TOKEN = SecretPattern(
    id="polar_personal_access_token",
    name="Polar Personal Access Token",
    description=(
        "Polar (polar.sh) personal access token — a user-scoped API credential"
        " for the developer monetization / merchant-of-record platform. Polar's"
        " server generates it as the literal 'polar_pat_' prefix followed by a"
        " fixed 43-character base62 body: 37 random alphanumeric characters plus"
        " a 6-character base62 CRC32 checksum, for 53 characters total. The token"
        " acts on behalf of the user across every Polar API scope it was issued"
        " with — reading customers and orders, issuing refunds, and managing"
        " products and benefits — so severity is high. Note that widely-copied"
        " third-party catalog entries describe the body as"
        " '[a-zA-Z0-9_-]{20,60}'; that charset and length are wrong. The"
        " generator emits base62 only (no underscore, no hyphen) at a fixed"
        " length, so this pattern implements the vendor's own generator shape."
    ),
    provider="polar",
    severity="high",
    # Independently authored from Polar's own server source: the personal access
    # token service defines TOKEN_PREFIX = "polar_pat_", and the shared token
    # helper in server/polar/kit/crypto.py generates the body as 37 random
    # base62 characters plus a 6-character base62 CRC32 checksum (43 total).
    # No third-party detector was consulted; the catalog-published
    # "[a-zA-Z0-9_-]{20,60}" body is contradicted by that generator.
    # Source: https://github.com/polarsource/polar/blob/main/server/polar/personal_access_token/service.py
    regex=re.compile(
        r"(?<![0-9A-Za-z_])(?P<secret>polar_pat_[0-9A-Za-z]{43})(?![0-9A-Za-z])",
        re.ASCII,
    ),
    confidence_base=0.95,  # unique prefix + fixed-length checksummed base62 body
    entropy_threshold=3.0,
    context_keywords=[
        "polar",
        "polar.sh",
        "POLAR_ACCESS_TOKEN",
        "polar_pat_",
        "Authorization",
    ],
    known_test_values={
        # Synthetic alphabet-sequence body, assembled by concatenation so no
        # scannable token literal exists in source. Down-scores to ~0.15.
        "polar_pat_" + "AbCdEfGhIj" + "KlMnOpQrSt" + "UvWxYz0123" + "456789AbCd" + "EfG",
    },
    recommendation=(
        "Revoke this token in the Polar dashboard under Settings > Developers >"
        " Personal access tokens and issue a replacement with the narrowest"
        " scope set required. Review recent orders, refunds, and benefit grants"
        " on the account for unauthorized activity."
    ),
    tags=["payment", "polar", "saas"],
)


POLAR_ORGANIZATION_ACCESS_TOKEN = SecretPattern(
    id="polar_organization_access_token",
    name="Polar Organization Access Token",
    description=(
        "Polar (polar.sh) organization access token — the organization-scoped"
        " counterpart to the personal access token, and the credential Polar's"
        " API reference tells server integrations to use. It shares the same"
        " generator as the personal token: the literal 'polar_oat_' prefix"
        " followed by a fixed 43-character base62 body (37 random characters"
        " plus a 6-character base62 CRC32 checksum), 53 characters total. It is"
        " not tied to a single user, so revoking a departing employee's account"
        " does not revoke it — a leaked organization token keeps full API access"
        " to the organization's customers, orders, and payouts until explicitly"
        " rotated. Severity is high."
    ),
    provider="polar",
    severity="high",
    # Independently authored from Polar's own server source: the organization
    # access token service defines the "polar_oat_" prefix and reuses the same
    # generate_token helper as the personal access token (37 random base62
    # characters + a 6-character base62 CRC32 checksum). The vendor's API
    # reference documents this token as the server-integration credential.
    # Source: https://github.com/polarsource/polar/blob/main/server/polar/organization_access_token/service.py
    regex=re.compile(
        r"(?<![0-9A-Za-z_])(?P<secret>polar_oat_[0-9A-Za-z]{43})(?![0-9A-Za-z])",
        re.ASCII,
    ),
    confidence_base=0.95,  # unique prefix + fixed-length checksummed base62 body
    entropy_threshold=3.0,
    context_keywords=[
        "polar",
        "polar.sh",
        "POLAR_ORGANIZATION_TOKEN",
        "polar_oat_",
        "Authorization",
    ],
    known_test_values={
        # Synthetic reverse-alphabet body, assembled by concatenation. ~0.15.
        "polar_oat_" + "ZyXwVuTsRq" + "PoNmLkJiHg" + "FeDcBa9876" + "543210ZyXw" + "VuT",
    },
    recommendation=(
        "Revoke this token in the Polar dashboard under the organization's"
        " Settings > Developers > Organization access tokens, then issue a"
        " replacement scoped to only the endpoints the integration calls."
        " Organization tokens survive user offboarding, so audit which"
        " integrations held this value before rotating."
    ),
    tags=["payment", "polar", "saas"],
)


POLAR_OAUTH2_CLIENT_SECRET = SecretPattern(
    id="polar_oauth2_client_secret",
    name="Polar OAuth2 Client Secret",
    description=(
        "Polar (polar.sh) OAuth2 client secret — the confidential credential of"
        " an OAuth2 application registered with Polar ('Login with Polar' and"
        " third-party apps acting on Polar organizations). It is paired with a"
        " public 'polar_ci_' client ID and presented at Polar's token endpoint"
        " to exchange authorization codes and refresh tokens. Polar's server"
        " mints it with the same generator as the personal and organization"
        " access tokens: the literal 'polar_cs_' prefix followed by a fixed"
        " 43-character base62 body (37 random characters plus a 6-character"
        " base62 CRC32 checksum), 52 characters total. A leaked secret lets an"
        " attacker impersonate the application and redeem any intercepted"
        " authorization code or refresh token for access to the customers,"
        " orders and payouts its users granted, so severity is high."
    ),
    provider="polar",
    severity="high",
    # Independently authored from Polar's own server source: the OAuth2
    # constants module defines CLIENT_SECRET_PREFIX = "polar_cs_", and both
    # authorization_server.py (generate_client_secret) and
    # service/oauth2_client.py mint it via the shared generate_token helper in
    # server/polar/kit/crypto.py (37 random base62 characters + a 6-character
    # base62 CRC32 checksum, zfill(6)). The public 'polar_ci_' client ID is
    # deliberately not matched. No third-party detector was consulted.
    # Source: https://github.com/polarsource/polar/blob/main/server/polar/oauth2/constants.py
    regex=re.compile(
        r"(?<![0-9A-Za-z_])(?P<secret>polar_cs_[0-9A-Za-z]{43})(?![0-9A-Za-z])",
        re.ASCII,
    ),
    confidence_base=0.95,  # unique prefix + fixed-length checksummed base62 body
    entropy_threshold=3.0,
    context_keywords=[
        "polar",
        "polar.sh",
        "POLAR_CLIENT_SECRET",
        "client_secret",
        "polar_cs_",
        "oauth2",
    ],
    known_test_values={
        # Single-character masks, assembled by concatenation so no scannable
        # secret literal exists in source. Each down-scores to ~0.15.
        "polar" + "_cs_" + "x" * 43,
        "polar" + "_cs_" + "X" * 43,
        "polar" + "_cs_" + "0" * 43,
    },
    recommendation=(
        "Regenerate the client secret for this OAuth2 application in the Polar"
        " dashboard under the organization's Settings > Developers > OAuth"
        " applications, and update every deployment that holds it. Review"
        " recently issued access and refresh tokens for the application and"
        " revoke any that were not requested by your own integration."
    ),
    tags=["payment", "polar", "saas", "oauth"],
)


POLAR_OAUTH2_ACCESS_TOKEN = SecretPattern(
    id="polar_oauth2_access_token",
    name="Polar OAuth2 Access / Refresh Token",
    description=(
        "Polar (polar.sh) OAuth2 access or refresh token — the bearer credential"
        " Polar's OAuth2 server issues to third-party apps that a user or"
        " organization has authorized. Access tokens carry the literal"
        " 'polar_at_u_' (user subject) or 'polar_at_o_' (organization subject)"
        " prefix and refresh tokens 'polar_rt_u_' / 'polar_rt_o_'. The body comes"
        " from the same generator as the personal and organization access"
        " tokens: 37 random base62 characters plus a 6-character base62 CRC32"
        " checksum, exactly 43 [0-9A-Za-z]. An access token acts on the"
        " granting user or organization across every scope it was issued with"
        " (customers, orders, refunds, products, benefits); a refresh token"
        " mints new access tokens until the grant is revoked. Severity is high."
    ),
    provider="polar",
    severity="high",
    # Independently authored from Polar's own server source: oauth2/constants.py
    # defines ACCESS_TOKEN_PREFIX = {user: "polar_at_u_", organization:
    # "polar_at_o_"} and REFRESH_TOKEN_PREFIX = {user: "polar_rt_u_",
    # organization: "polar_rt_o_"}; oauth2/authorization_server.py mints both via
    # generate_token(prefix=...), and kit/crypto.py builds the 43-char body
    # (37 random base62 + 6-char base62 CRC32). No third-party detector consulted.
    # Source: https://github.com/polarsource/polar/blob/main/server/polar/oauth2/constants.py
    regex=re.compile(
        r"(?<![0-9A-Za-z_])(?P<secret>polar_(?:at|rt)_[uo]_[0-9A-Za-z]{43})(?![0-9A-Za-z])",
        re.ASCII,
    ),
    confidence_base=0.95,  # four exact prefixes + fixed-length checksummed base62 body
    entropy_threshold=3.0,
    context_keywords=[
        "polar",
        "polar.sh",
        "POLAR_ACCESS_TOKEN",
        "access_token",
        "refresh_token",
        "Authorization",
    ],
    known_test_values={
        # Single-character masks for all four prefixes, assembled by
        # concatenation so no scannable token literal exists in source. ~0.15.
        "polar_" + sub + ch * 43
        for sub in ("at_u_", "at_o_", "rt_u_", "rt_o_")
        for ch in ("x", "X", "0")
    },
    recommendation=(
        "Revoke the OAuth2 grant: the user or organization can disconnect the"
        " app from Polar's settings, or the app owner can call Polar's OAuth2"
        " token-revocation endpoint (revoking the refresh token also ends its"
        " access tokens). Then re-run the authorization flow, keep tokens out"
        " of source and logs, and review recent orders, refunds, and benefit"
        " grants on the affected account for unauthorized activity."
    ),
    tags=["payment", "polar", "saas", "oauth"],
)


POLAR_CUSTOMER_SESSION_TOKEN = SecretPattern(
    id="polar_customer_session_token",
    name="Polar Customer Session Token",
    description=(
        "Polar (polar.sh) customer session token — the bearer credential a"
        " merchant's backend mints (POST /v1/customer-sessions/) so one of its"
        " customers can call Polar's Customer Portal API: view orders and"
        " invoices, manage subscriptions and payment methods, and claim"
        " benefits such as license keys and file downloads. Polar's server"
        " mints it with the same generator as the personal and organization"
        " access tokens: the literal 'polar_cst_' prefix followed by a fixed"
        " 43-character base62 body (37 random characters plus a 6-character"
        " base62 CRC32 checksum), 53 characters total. It expires after one"
        " hour and is scoped to a single customer, so severity is medium; a"
        " leaked token still exposes that customer's billing data and lets an"
        " attacker change or cancel their subscriptions until it expires."
    ),
    provider="polar",
    severity="medium",
    # Independently authored from Polar's own server source: the customer
    # session service defines CUSTOMER_SESSION_TOKEN_PREFIX = "polar_cst_" and
    # mints via generate_token_hash_pair(prefix=...), whose generate_token in
    # server/polar/kit/crypto.py builds the 43-char body (37 random base62 +
    # 6-char base62 CRC32, zfill(6)). No third-party detector was consulted.
    # Source: https://github.com/polarsource/polar/blob/main/server/polar/customer_session/service.py
    regex=re.compile(
        r"(?<![0-9A-Za-z_])(?P<secret>polar_cst_[0-9A-Za-z]{43})(?![0-9A-Za-z])",
        re.ASCII,
    ),
    confidence_base=0.95,  # unique prefix + fixed-length checksummed base62 body
    entropy_threshold=3.0,
    context_keywords=[
        "polar",
        "polar.sh",
        "customer_session",
        "customer-sessions",
        "customer_portal",
        "polar_cst_",
    ],
    known_test_values={
        # Single-character masks, assembled by concatenation so no scannable
        # token literal exists in source. Each down-scores to ~0.15.
        "polar" + "_cst_" + "x" * 43,
        "polar" + "_cst_" + "X" * 43,
        "polar" + "_cst_" + "0" * 43,
    },
    recommendation=(
        "Customer session tokens expire after one hour, but do not wait: stop"
        " exposing the token (remove it from logs, URLs and client storage),"
        " keep the organization access token that minted it server-side, and"
        " only pass customer session tokens to the customer they belong to."
        " Review that customer's subscriptions, payment methods and claimed"
        " benefits in the Polar dashboard for changes made while it was"
        " exposed."
    ),
    tags=["payment", "polar", "saas"],
)


POLAR_CLIENT_REGISTRATION_TOKEN = SecretPattern(
    id="polar_client_registration_token",
    name="Polar Client Registration Token",
    description=(
        "Polar (polar.sh) OAuth2 client registration access token — the RFC"
        " 7591/7592 credential Polar issues when an OAuth2 client is"
        " registered. Presented as a Bearer token at the client-configuration"
        " endpoint, it lets the holder read, update or delete that OAuth"
        " client's registration (redirect URIs, scopes, client secret). Polar's"
        " server mints it with the same generator as its other tokens: the"
        " literal 'polar_crt_' prefix followed by a fixed 43-character base62"
        " body (37 random characters plus a 6-character base62 CRC32"
        " checksum), 53 characters total. It is long-lived, and a leaked token"
        " lets an attacker redirect the app's authorization flow to a host they"
        " control, so severity is high."
    ),
    provider="polar",
    severity="high",
    # Independently authored from Polar's own server source: the OAuth2
    # constants module defines CLIENT_REGISTRATION_TOKEN_PREFIX = "polar_crt_",
    # service/oauth2_client.py mints it via generate_token(prefix=...), and the
    # shared helper in server/polar/kit/crypto.py builds the 43-char body (37
    # random base62 + 6-char base62 CRC32, zfill(6)). No third-party detector
    # was consulted.
    # Source: https://github.com/polarsource/polar/blob/main/server/polar/oauth2/constants.py
    regex=re.compile(
        r"(?<![0-9A-Za-z_])(?P<secret>polar_crt_[0-9A-Za-z]{43})(?![0-9A-Za-z])",
        re.ASCII,
    ),
    confidence_base=0.95,  # unique prefix + fixed-length checksummed base62 body
    entropy_threshold=3.0,
    context_keywords=[
        "polar",
        "polar.sh",
        "registration_access_token",
        "registration_client_uri",
        "polar_crt_",
        "oauth2",
    ],
    known_test_values={
        # Single-character masks, assembled by concatenation so no scannable
        # token literal exists in source. Each down-scores to ~0.15.
        "polar" + "_crt_" + "x" * 43,
        "polar" + "_crt_" + "X" * 43,
        "polar" + "_crt_" + "0" * 43,
    },
    recommendation=(
        "Treat the OAuth2 client as compromised: delete and re-register it (or"
        " rotate its credentials) in the Polar dashboard under the"
        " organization's Settings > Developers > OAuth applications, which"
        " invalidates the registration token. Verify the client's redirect"
        " URIs and scopes were not altered, and revoke any access or refresh"
        " tokens issued after the leak."
    ),
    tags=["payment", "polar", "saas", "oauth"],
)


# ===================================================
# MERCURY (2026-07-27)
# ===================================================

MERCURY_PRODUCTION_API_TOKEN = SecretPattern(
    id="mercury_production_api_token",
    name="Mercury Production API Token",
    description=(
        "Mercury (mercury.com) production API token — the bearer credential for"
        " a live business bank account. Mercury's API reference shows it"
        " transported as 'secret-token:mercury_production_...' in the"
        " Authorization header. The structure is the literal"
        " 'mercury_production_' prefix, a short lowercase sub-tag, an"
        " underscore, a 40-50 character alphanumeric body, and the literal"
        " terminator '_yrucrem' ('mercury' reversed). That terminator is the"
        " reliable structural anchor and is required by this pattern, which"
        " makes a false positive on unrelated text effectively impossible."
        " Because the token reads balances and transactions and can move money"
        " out of a real bank account, severity is critical — this is the"
        " highest-impact credential class in the library."
    ),
    provider="mercury",
    severity="critical",
    # Independently authored from Mercury's own "Getting started with your API"
    # reference, whose curl examples print a full production token verbatim
    # three times in the 'secret-token:' Authorization header. The prefix, the
    # lowercase sub-tag segment, the alphanumeric body and the trailing
    # '_yrucrem' terminator are all read directly off those vendor examples.
    # No third-party detector was consulted.
    # Source: https://docs.mercury.com/reference/getting-started-with-your-api
    regex=re.compile(
        r"(?<![0-9A-Za-z_])"
        r"(?P<secret>mercury_production_[a-z]{3,6}_[0-9A-Za-z]{40,50}_yrucrem)"
        r"(?![0-9A-Za-z])",
        re.ASCII,
    ),
    confidence_base=0.95,  # prefix AND literal terminator — no realistic FP surface
    entropy_threshold=0.0,  # the '_yrucrem' terminator is the anchor, not randomness
    context_keywords=[
        "mercury",
        "secret-token",
        "MERCURY_API_TOKEN",
        "Authorization",
        "banking",
    ],
    known_test_values={
        # Mercury's own documentation example, repeated verbatim three times on
        # the "Getting started with your API" page. Assembled by concatenation
        # so no contiguous token literal exists in source. Down-scores to ~0.15.
        "mercury_production_"
        + "wma_"
        + "24SCp4G81X3yHL4Wq8FgzuaP9ye3VKf2mgTDctXyRg5HY"
        + "_yrucrem",
    },
    recommendation=(
        "Treat this as a live banking credential. Revoke it immediately in the"
        " Mercury dashboard under Settings > Developers > API tokens, then"
        " review the account's transactions, recipients, and pending payments"
        " for unauthorized activity and notify Mercury support if anything is"
        " unrecognized."
    ),
    tags=["payment", "mercury", "banking", "fintech"],
)


# ===================================================
# RAMP
# ===================================================

RAMP_CLIENT_SECRET = SecretPattern(
    id="ramp_client_secret",
    name="Ramp API Client Secret",
    description=(
        "Ramp (ramp.com) developer API client secret — the literal 'ramp_sec_' prefix"
        " followed by exactly 48 alphanumerics (57 characters total). Paired with a"
        " non-secret 'ramp_id_' client identifier in the OAuth client-credentials"
        " exchange. Ramp issues corporate cards and moves company money, so a leaked"
        " client secret is a fintech-grade compromise: severity critical."
    ),
    provider="ramp",
    severity="critical",
    # Ramp's developer API getting-started guide documents the client
    # id / client secret pair and the 'ramp_sec_' prefix on the secret half.
    # The 'ramp_id_' companion is an identifier, not a credential, and is
    # deliberately NOT registered. Body length is a fixed 48 alphanumerics.
    # Source: https://docs.ramp.com/developer-api/v1/getting-started
    regex=re.compile(
        r"(?<![0-9A-Za-z_])"
        r"(?P<secret>ramp_sec_[0-9A-Za-z]{48})"
        r"(?![0-9A-Za-z])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # nine-character vendor prefix + fixed length carry the signal
    context_keywords=[
        "ramp",
        "RAMP_CLIENT_SECRET",
        "client_secret",
        "ramp_id",
        "oauth",
    ],
    known_test_values={"ramp_sec_" + "0" * 48},
    recommendation=(
        "Rotate this client secret immediately in the Ramp developer dashboard under"
        " Developer > API clients, then review recent card, transfer and reimbursement"
        " activity on the affected Ramp account."
    ),
    tags=["payment", "ramp", "fintech", "corporate-card"],
)


# ===================================================
# BRAINTREE
# ===================================================

BRAINTREE_OAUTH_ACCESS_TOKEN = SecretPattern(
    id="braintree_oauth_access_token",
    name="Braintree OAuth Access Token (Production)",
    description=(
        "Braintree OAuth access token scoped to the production gateway. The credential is"
        " '$'-delimited -- access_token$<environment>$<merchant_id>$<secret> -- and only the"
        " 'production' environment is reported. It authorizes live payment-gateway operations"
        " on a merchant account: creating and refunding transactions, and vaulting customers"
        " and payment methods. Severity critical."
    ),
    provider="braintree",
    severity="critical",
    # The literal 'access_token' prefix is asserted by Braintree's OWN validator:
    # braintree_ruby lib/braintree/credentials_parser.rb raises a ConfigurationError
    # unless the value starts with "access_token". The '$'-delimited layout comes from
    # that same file and from braintree_python braintree/credentials_parser.py, both of
    # which read split("$")[1] as the environment and split("$")[2] as the merchant id --
    # so the secret is segment 3. The legal environment values are exactly development /
    # integration / qa / sandbox / production (braintree_python braintree/environment.py,
    # Environment.All); only 'production' represents a live credential and only it is
    # matched. Neither SDK validates the secret segment and Braintree publishes no width
    # for it, so the 24-character 'access_token$production$' literal carries the precision
    # here and the body is bounded generously rather than pinned to a third-party guess.
    # Source: https://github.com/braintree/braintree_ruby/blob/master/lib/braintree/credentials_parser.rb
    regex=re.compile(
        r"(?<![0-9A-Za-z_-])"
        r"(?P<secret>access_token\$production\$[A-Za-z0-9_-]{8,40}"
        r"\$[A-Za-z0-9]{16,64})"
        r"(?![0-9A-Za-z])",
        re.ASCII,
    ),
    confidence_base=0.95,  # 24-character vendor-unique literal anchor
    entropy_threshold=0.0,  # the literal anchor carries the signal; the body width is unknown
    context_keywords=[
        "braintree",
        "BRAINTREE_ACCESS_TOKEN",
        "paypal",
        "gateway",
        "merchant",
    ],
    known_test_values={
        "access_token" + "$production$" + "0123456789abcdef" + "$" + "0123456789abcdef" * 2,
        "access_token" + "$production$" + "0" * 16 + "$" + "0" * 32,
    },
    recommendation=(
        "Revoke this access token immediately: call Braintree's OAuth revoke-access-token"
        " endpoint, or disconnect the OAuth grant for the affected merchant from the"
        " connected application. Rotate the paired refresh token as well -- the access token"
        " expires 24 hours after creation but the refresh token does not, so it can mint new"
        " ones. Then audit recent transactions, refunds and vault activity on that merchant"
        " account."
    ),
    tags=["payment", "braintree", "paypal", "oauth", "fintech"],
)


# ===================================================
# MOLLIE (2026-08-13 — split live / test, both context-gated)
# ===================================================
#
# Mollie ships one credential shape for two very different credentials:
# 'live_' + >=30 word chars and 'test_' + >=30 word chars (the vendor's own
# TokenValidator pins /^(live|test)_\w{30,}$/). They are split into two
# patterns because a live key is full Payments API auth and a test key cannot
# move money, and the registry prices live-vs-test separately elsewhere
# (stripe_live_secret_key vs stripe_test_secret_key).
#
# Both arms are context-gated on a Mollie key label. A bare (live|test)_ +
# 30..64 alphanumeric body is NOT unique -- it overlaps two detectors that
# already ship in this registry:
#   * gocardless_access_token (this module): live_ + 40 chars. A GoCardless
#     token whose 40 characters happen to be pure alphanumeric sits inside
#     Mollie's width window. The left-edge lookbehind does not separate them:
#     GoCardless's live_ is also at a word boundary.
#   * lob_api_key (comms.py): (live|test)_ + a 35-character body -- the same
#     prefix set AND inside Mollie's width window, on both arms.
# Both of those neighbours are themselves label-gated ('gocardless' / 'lob'),
# so gating Mollie the same way makes all three mutually exclusive on real
# text. This is the Lob precedent applied verbatim, down to the 0.85 base and
# the label-then-separator regex shape.
#
# Stripe is a separate, weaker problem and is handled structurally: the
# (?<![A-Za-z0-9_]) guard before the secret rejects sk_live_ / sk_test_ /
# pk_live_ / rk_live_, because those prefixes end in an underscore. Verified
# against modern 51-prefixed ~60-character Stripe keys, not just the short
# 24-character documentation key.

MOLLIE_TEST_API_KEY = SecretPattern(
    id="mollie_test_api_key",
    name="Mollie Test API Key",
    description=(
        "Mollie test-mode API key — the literal prefix 'test_' followed by a"
        " 30-64 character alphanumeric body, gated on a nearby Mollie key"
        " label. Authenticates against the Mollie Payments API in test mode:"
        " it exposes account structure, webhook configuration and test-mode"
        " payment data, but cannot charge a card, issue a real refund or move"
        " money, which is why it is medium rather than critical."
        "\n\n"
        "Collision guard. The 'test_' prefix and this width window are shared"
        " with lob_api_key (test_ + a 35-character body), so this pattern is"
        " label-gated exactly as Lob is; a Lob key under a Lob label reports as"
        " Lob and nothing else. Stripe's sk_test_ / pk_test_ keys cannot match:"
        " the secret must begin at 'test_' immediately after the label"
        " separator, and the (?<![A-Za-z0-9_]) guard rejects the underscore"
        " that Stripe's prefixes end with. Regression tests cover both"
        " directions."
    ),
    provider="mollie",
    severity="medium",
    # Body charset is a deduction, not a vendor quote: Mollie's validator says
    # \w (which admits '_'), but zero published Mollie examples contain one, so
    # the tighter [A-Za-z0-9] ships and an underscore-bearing key is an
    # accepted, documented recall gap. The 64 ceiling is ClassiFinder's, not
    # Mollie's — the vendor sets no upper bound, so a longer token misses
    # CLEANLY rather than partially matching (rollbar_project_access_token
    # precedent). The Mollie label gate, the boundary guards and the
    # case-exact prefix are likewise our own anti-collision work.
    # Format per mollie/mollie-api-php src/Http/Auth/TokenValidator.php,
    # API_KEY_PATTERN = /^(live|test)_\w{30,}$/ (URLs in ATTRIBUTION.md).
    regex=re.compile(
        r"(?<![0-9A-Za-z])"
        r"(?i:mollie[0-9A-Za-z._>-]{0,24}(?:key|token|secret))"
        r"[\s]*[=:(>\"'\s]+"
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>test_[A-Za-z0-9]{30,64})"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.85,  # bare test_ prefix — the Mollie label gate carries the weight
    entropy_threshold=3.5,
    context_keywords=[
        "mollie",
        "MOLLIE_API_KEY",
        "api.mollie.com",
        "setApiKey",
        "payment",
    ],
    known_test_values={
        # Mollie's own README placeholder, identical across the official PHP,
        # Python and Node SDKs. Assembled by concatenation so no contiguous
        # key literal exists in this source file. Down-scores to ~0.15.
        "test_" + "dHar4XY7LxsDOtmnkVtjNVWXLSlXsM",
    },
    recommendation=(
        "Revoke this key in the Mollie Dashboard under Developers > API keys"
        " and generate a replacement. A test key cannot move money, but it"
        " reveals your account structure, webhook endpoints and test-mode"
        " payment history — and its presence usually means the matching live"
        " key is handled the same way, so audit that too."
    ),
    tags=["payment", "mollie", "test-credential"],
)


MOLLIE_LIVE_API_KEY = SecretPattern(
    id="mollie_live_api_key",
    name="Mollie Live API Key",
    description=(
        "Mollie live-mode API key — the literal prefix 'live_' followed by a"
        " 30-64 character alphanumeric body, gated on a nearby Mollie key"
        " label. This is full Payments API authentication: it can read every"
        " payment and customer record, issue refunds and move money, hence"
        " critical."
        "\n\n"
        "Collision guard. The 'live_' prefix and this width window are shared"
        " with two detectors already in the registry —"
        " gocardless_access_token (live_ + 40 characters, pure-alphanumeric"
        " instances of which fall inside this window) and lob_api_key (live_ +"
        " 35 characters). Both are themselves label-gated, so gating Mollie the"
        " same way makes all three mutually exclusive on real text; a"
        " GoCardless or Lob token under its own label reports as that provider"
        " and produces no Mollie finding. Stripe's sk_live_ / pk_live_ /"
        " rk_live_ keys cannot match because the secret must begin at 'live_'"
        " immediately after the label separator and the (?<![A-Za-z0-9_]) guard"
        " rejects their trailing underscore. The cost is real: a live_ key with"
        " no Mollie label within ~24 characters is deliberately not reported."
        " That recall gap is accepted in exchange for not cross-firing on two"
        " shipping detectors."
    ),
    provider="mollie",
    severity="critical",
    # Prefix set and the >=30 body floor are the vendor's own: mollie-api-php's
    # TokenValidator pins /^(live|test)_\w{30,}$/, and mollie-api-python's
    # client.py corroborates the prefix set with ^(live|test)_\w+$ and the
    # error "An API key must start with 'test_' or 'live_'". Body charset
    # ([A-Za-z0-9], not \w), the 64 ceiling, the case-exact prefix and the
    # whole Mollie label gate are ClassiFinder's tightening — see
    # ATTRIBUTION.md. No third-party detector catalog was used.
    # Format per mollie/mollie-api-php src/Http/Auth/TokenValidator.php and
    # mollie/mollie-api-python mollie/api/client.py (URLs in ATTRIBUTION.md).
    regex=re.compile(
        r"(?<![0-9A-Za-z])"
        r"(?i:mollie[0-9A-Za-z._>-]{0,24}(?:key|token|secret))"
        r"[\s]*[=:(>\"'\s]+"
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>live_[A-Za-z0-9]{30,64})"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.85,  # bare live_ prefix — the Mollie label gate carries the weight
    entropy_threshold=3.5,
    context_keywords=[
        "mollie",
        "MOLLIE_API_KEY",
        "api.mollie.com",
        "setApiKey",
        "payment",
    ],
    known_test_values={
        # The live_ rendering of Mollie's own README placeholder body.
        # Concatenated so no contiguous key literal exists in this source file.
        "live_" + "dHar4XY7LxsDOtmnkVtjNVWXLSlXsM",
    },
    recommendation=(
        "Treat this as a live payment credential and revoke it immediately in"
        " the Mollie Dashboard under Developers > API keys, then create a"
        " replacement. Before assuming impact, audit recent payments, refunds"
        " and settlements in the Dashboard — a live key can issue refunds and"
        " read full customer and payment records."
    ),
    tags=["payment", "mollie", "fintech"],
)


# ===================================================
# PLAID ACCESS TOKEN (2026-09-07)
# ===================================================

# Registered in the PAYMENT module rather than identity because that is what
# the credential does and where its neighbours already live: a Plaid access
# token is the per-Item bank credential the rest of the Plaid API is called
# with — Transactions, Balance, Auth (account and routing numbers) and, where
# the client is enabled for it, Transfer. The module already holds the other
# banking-rail credentials (Mercury, Ramp, Mercado Pago, Mollie, Xendit), and
# an operator triaging a leak reads this next to those, not next to an SSO
# token.
#
# The format is Plaid's own, from its published glossary: 'access-' + the
# environment + '-' + an RFC4122 UUID. All three environment literals are kept.
# 'development' was retired as a Plaid environment, but tokens minted against
# it still exist in old code and old databases, and a detector that only
# understands current environments would silently miss exactly the stale
# credentials most likely to still be sitting in a repository.
#
# THE PUBLISHED SANDBOX EXAMPLE IS PINNED AS A KNOWN TEST VALUE. Plaid's
# quickstart, its tutorials and thousands of derivative blog posts print the
# same 'access-sandbox-…' value verbatim; without the pin it would be a
# recurring 0.99 finding in documentation. It is registered explicitly rather
# than left to the FP wordlist because confidence_base 0.95 sits above the
# wordlist's 0.85 gate (scanner.py), so the wordlist never gets a chance to run.
#
# Severity critical, and deliberately NOT downgraded for sandbox tokens: the
# pattern reports which environment it saw in the value itself, and a rule that
# priced sandbox tokens lower would be one string substitution away from
# mispricing a production token.

PLAID_ACCESS_TOKEN = SecretPattern(
    id="plaid_access_token",
    name="Plaid Access Token",
    description=(
        "Plaid access token — 'access-' followed by the environment"
        " ('sandbox', 'development' or 'production'), a hyphen, and an RFC4122"
        " UUID. This is the long-lived per-Item credential every subsequent"
        " Plaid API call is made with: transactions and balances for the linked"
        " bank account, account and routing numbers through Auth, and money"
        " movement through Transfer where the client is enabled for it."
    ),
    provider="plaid",
    severity="critical",
    # Format per Plaid's own published glossary: an access token is
    # 'access-<environment>-<UUID>'. The environment literals, the hyphen
    # separators and the UUID shape are all the vendor's. Guards, confidence
    # and known_test_values are ClassiFinder's own.
    # Source: https://plaid.com/docs/quickstart/glossary/
    regex=re.compile(
        r"(?<![0-9A-Za-z-])"
        r"(?P<secret>access-(?:sandbox|development|production)-"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"
        r"(?![0-9A-Za-z-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # literal prefix + environment + UUID structure
    context_keywords=[
        "plaid",
        "access_token",
        "ACCESS_TOKEN",
        "PLAID_ACCESS_TOKEN",
        "item_id",
        "link_token",
    ],
    known_test_values={
        # Plaid's own quickstart prints this exact sandbox token, and it is
        # reproduced verbatim across the tutorial ecosystem. Assembled by
        # concatenation so no contiguous token literal is committed to source.
        # Lands at ~0.15.
        "access-" + "sandbox-" + "de3ce8ef-33f8-452c-a685-8671031fc0f6",
        # Nil / all-f UUID masks, the usual redaction shapes.
        "access-" + "sandbox-" + "00000000-0000-0000-0000-000000000000",
        "access-" + "production-" + "00000000-0000-0000-0000-000000000000",
    },
    recommendation=(
        "Rotate the Item's access token via /item/access_token/invalidate,"
        " which issues a replacement and kills this one, or remove the Item"
        " entirely with /item/remove if it should no longer be linked. Then"
        " treat the linked account's data as disclosed for the exposure"
        " window: balances, transaction history and, if Auth is enabled,"
        " account and routing numbers. Check Plaid's activity log for calls"
        " you did not make, and if Transfer is enabled on the client, review"
        " transfers originated during that window."
    ),
    tags=["payment", "plaid", "banking", "fintech"],
)

# ===================================================
# WOOCOMMERCE REST API CONSUMER SECRET (2026-10-05)
# ===================================================
# WooCommerce issues REST API credentials as a consumer key / consumer secret
# pair. In the vendor's own source (GPL plugin, read for the format only),
# includes/class-wc-auth.php mints them as 'ck_' . wc_rand_hash() and
# 'cs_' . wc_rand_hash(), and includes/wc-core-functions.php defines
# wc_rand_hash() as bin2hex(random_bytes(20)). Net: 'cs_' + exactly 40
# lowercase hex, 43 characters. Only the SECRET is matched; the 'ck_' key is
# a context keyword.
#
# 'cs_' is a short, common prefix, so the guards do the work: BOTH REFUSE
# [A-Za-z0-9_-], so 'cs_' is never carved out of a longer identifier
# (e.g. 'docs_<sha1>') and a 41-hex run matches nothing. The pure-hex body
# cannot be a Stripe Checkout Session id ('cs_live_' / 'cs_test_' + base62):
# 'l', 'i', 'v', 't', 's' are not hex.
#
# Severity high: the pair authenticates as the WordPress user that created it,
# with read or read/write access to orders, customers (PII) and products.

WOOCOMMERCE_CONSUMER_SECRET = SecretPattern(
    id="woocommerce_consumer_secret",
    name="WooCommerce REST API Consumer Secret",
    description=(
        "WooCommerce REST API consumer secret — the literal 'cs_' prefix"
        " followed by exactly 40 lowercase hex characters. Paired with its 'ck_'"
        " consumer key it authenticates to /wp-json/wc/v3 as the WordPress user"
        " that created it, exposing orders, customer PII and products."
    ),
    provider="woocommerce",
    severity="high",
    # The vendor's source mints the secret as 'cs_' . wc_rand_hash(), and
    # wc_rand_hash() (includes/wc-core-functions.php) is
    # bin2hex(random_bytes(20)) — exactly 40 lowercase hex. Guards,
    # confidence and test values are ClassiFinder's own.
    # Source: https://github.com/woocommerce/woocommerce/blob/trunk/plugins/woocommerce/includes/class-wc-auth.php
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>cs_[0-9a-f]{40})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,  # hex body is ~4.0 bits/char — the exact 'cs_' + 40-hex layout carries the precision
    context_keywords=[
        "woocommerce",
        "consumer_secret",
        "consumer_key",
        "WOOCOMMERCE_CONSUMER_SECRET",
        "wc/v3",
        "ck_",
    ],
    known_test_values={
        # Masks inside the [0-9a-f] body charset. confidence_base 0.90 sits
        # above the 0.85 FP-wordlist gate, so they are pinned here (-> ~0.15).
        "cs_" + "0" * 40,
        "cs_" + "a" * 40,
        "cs_" + "f" * 40,
        "cs_" + "0123456789abcdef" * 2 + "01234567",
    },
    recommendation=(
        "Revoke this key in WordPress admin (WooCommerce > Settings > Advanced"
        " > REST API) and create a replacement, then update every integration"
        " that uses the ck_/cs_ pair. Review orders, customers and products for"
        " changes made through the REST API during the exposure window, and"
        " treat customer data as disclosed if the key had read access."
    ),
    tags=["payment", "woocommerce", "ecommerce", "wordpress"],
)



# ===================================================
# RAINFOREST PAY API KEY (2026-10-05)
# ===================================================
# Rainforest (rainforestpay.com) is a payment-facilitation API for software
# platforms. Its API reference states that API keys "are prefixed with
# apikey_ in production and sbx_apikey_ in sandbox", and the vendor's API-keys
# guide shows a create-key response whose api_key is 'apikey_' + 64
# lowercase hex. Net: optional 'sbx_' + 'apikey_' + exactly 64 lowercase hex.
#
# 'apikey_' alone reads like a generic word, so precision comes from the exact
# 64-lowercase-hex body plus BOTH GUARDS REFUSING [A-Za-z0-9_-]. The left guard
# is what keeps this disjoint from Paddle's 'pdl_live_apikey_' /
# 'pdl_sdbx_apikey_' keys: the 'apikey_' inside them is preceded by '_', so it
# can never start a match (and Paddle's 'sdbx' is not 'sbx').
#
# Severity critical: API keys generally carry broad permissions over the
# platform's merchants, payins, refunds and deposits (the vendor's own
# guidance is that they must never reach a browser).

RAINFOREST_PAY_API_KEY = SecretPattern(
    id="rainforest_pay_api_key",
    name="Rainforest Pay API Key",
    description=(
        "Rainforest (rainforestpay.com) API key — 'apikey_' (production) or"
        " 'sbx_apikey_' (sandbox) followed by exactly 64 lowercase hex"
        " characters. A long-lived server credential with broad permissions"
        " over merchants, payins, refunds and deposits."
    ),
    provider="rainforest",
    severity="critical",
    # The vendor's API reference gives the 'apikey_' / 'sbx_apikey_' prefixes
    # (docs.rainforestpay.com/reference/authentication); the API-keys guide's
    # create-key response shows the 64-lowercase-hex body. Guards, confidence
    # and test values are ClassiFinder's own.
    # Source: https://docs.rainforestpay.com/docs/api-keys
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>(?:sbx_)?apikey_[0-9a-f]{64})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,  # hex body is ~4.0 bits/char — the exact prefix + 64-hex layout carries the precision
    context_keywords=["rainforest", "rainforestpay", "api.rainforestpay.com", "RAINFOREST_API_KEY", "Bearer"],
    known_test_values={
        # The vendor's documentation example and hex masks. confidence_base
        # 0.90 sits above the 0.85 FP-wordlist gate, so they are pinned (~0.15).
        "api" + "key_1ad1c535b0c0093e7b9bf093d7e3444cd0e2ddefab36199216f555c3efa65d63",
    } | {
        env + "api" + "key_" + fill * 64
        for env in ("", "sbx_")
        for fill in ("0", "a", "f")
    },
    recommendation=(
        "Delete or disable this API key via the Rainforest API"
        " (DELETE /v1/api_keys/{api_key_id}) or the Platform Portal, create a"
        " replacement scoped by statements and constraints to what the"
        " integration needs, and update every server that uses it. Review"
        " payins, refunds, deposit-method and merchant changes made during the"
        " exposure window."
    ),
    tags=["payment", "rainforest", "fintech"],
)



# ===================================================
# CASHFREE PAYMENTS SECRET KEY — 'cfsk_ma_prod_' / 'cfsk_ma_test_' (2026-10-08)
# ===================================================

# Cashfree Payments (India) authenticates its Payment Gateway / Payouts APIs
# with an App ID (x-client-id) and a Secret Key (x-client-secret). The Secret
# Key starts with 'cfsk_ma_prod_' in production and 'cfsk_ma_test_' in the
# sandbox, then 32 lowercase hex, '_' and 8 lowercase hex. Header usage per
# https://www.cashfree.com/docs/api-reference/authentication.
#
# THE PREFIX IS NOT VENDOR-DOCUMENTED: Cashfree's own docs show placeholders
# only. 'cfsk_ma_prod_' is stated by an integrator's public help doc, and the
# 32 + 8 lowercase-hex layout was measured on public values (every complete
# instance had exactly that shape; the measured sources are deliberately not
# named because they hold live keys).
#
# The literal prefix, the environment literal and the two fixed-width hex
# segments make this structurally anchored, so confidence is 0.95 with no
# entropy gate. 0.95 also sits above the 0.85 FP-wordlist gate, so the
# 'test' literal in a sandbox key does not sink it. Guards refuse
# [A-Za-z0-9_-] on both sides: a longer key matches nothing rather than
# being truncated.
#
# Severity critical: a production secret key creates orders, refunds and
# (with Payouts) moves money. A sandbox key is matched by the same pattern;
# it cannot move real funds, which the recommendation spells out.

CASHFREE_SECRET_KEY = SecretPattern(
    id="cashfree_secret_key",
    name="Cashfree Payments Secret Key",
    description=(
        "Cashfree Payments API secret key (x-client-secret) — 'cfsk_ma_prod_'"
        " (production) or 'cfsk_ma_test_' (sandbox) followed by 32 lowercase"
        " hex, '_' and 8 lowercase hex. Paired with the App ID to call the"
        " Payment Gateway and Payouts APIs."
    ),
    provider="cashfree",
    severity="critical",
    # Prefix per an integrator's public Cashfree setup guide ("The Secret Key
    # usually starts with cfsk_ma_prod_"); Cashfree's own docs show
    # placeholders only. The 32 + 8 lowercase-hex layout was measured on
    # public values. Guards, confidence and known_test_values are
    # ClassiFinder's own.
    # Source: https://sitesplaced.com/help/payments-and-orders/connect-cashfree
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>cfsk_ma_(?:prod|test)_[0-9a-f]{32}_[0-9a-f]{8})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # hex segments are ~4.0 bits/char — the fixed layout carries the precision
    context_keywords=[
        "cashfree",
        "CASHFREE_SECRET_KEY",
        "x-client-secret",
        "x-client-id",
        "cashfree.com",
        "secret key",
    ],
    known_test_values={
        # Single-character hex masks — how docs and redacted configs render
        # this key. 0.95 sits above the 0.85 FP-wordlist gate, so they are
        # pinned (~0.15). Built by concatenation so no contiguous key-shaped
        # literal sits in source (Cashfree is a GitHub secret-scanning partner).
        "cf" + "sk_ma_" + env + "_" + fill * 32 + "_" + fill * 8
        for env in ("prod", "test")
        for fill in ("0", "a", "f")
    },
    recommendation=(
        "Regenerate the secret key in the Cashfree Merchant Dashboard"
        " (Developers > API Keys) for the affected environment, update every"
        " server that sends it as x-client-secret, and review orders, refunds,"
        " payouts and beneficiary changes made during the exposure window."
        " A 'cfsk_ma_test_' key is a sandbox credential and cannot move real"
        " funds, but should still be rotated and purged from history. Store the"
        " key in a secrets manager and never ship it to a client app."
    ),
    tags=["payment", "cashfree", "fintech", "india"],
)


# ===================================================
# NOSTR / BIP-32 / CARDANO (2026-11-16)
# ===================================================

_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

NOSTR_NSEC_PRIVATE_KEY = SecretPattern(
    id="nostr_nsec_private_key",
    name="Nostr nsec Private Key",
    description=(
        "Nostr private key in NIP-19 bech32 form — the human-readable part"
        " 'nsec', the separator '1', then 58 bech32 characters (52 for the"
        " 32-byte secp256k1 private key plus a 6-character checksum), 63"
        " characters in total. Whoever holds it can sign events as that Nostr"
        " identity. The public 'npub1' form is not matched."
    ),
    provider="nostr",
    severity="critical",
    # NIP-19: bech32 with HRP 'nsec' for private keys ('npub' is the public
    # key and is excluded by the literal HRP). 32 bytes -> 52 data characters
    # + 6 checksum characters.
    # Source: https://github.com/nostr-protocol/nips/blob/master/19.md
    regex=re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>nsec1[" + _BECH32 + r"]{58})"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=3.0,  # random bech32 bodies score ~4.6 bits; masks fall below
    context_keywords=[
        "nostr",
        "nsec",
        "NOSTR_PRIVATE_KEY",
        "NOSTR_NSEC",
        "relay",
        "private key",
    ],
    known_test_values={
        # The NIP-19 specification's own test vector, split so no scannable
        # key literal exists in source.
        "nsec1" + "vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5",
        *("nsec1" + fill * 58 for fill in ("q", "x")),
    },
    recommendation=(
        "Treat the Nostr identity as compromised: a private key cannot be"
        " revoked. Generate a new key pair, announce the migration from the old"
        " npub to your followers, and move any NIP-05 or Lightning address"
        " mappings to the new key."
    ),
    tags=["crypto", "nostr", "private-key", "bech32"],
)


BIP32_EXTENDED_PRIVATE_KEY = SecretPattern(
    id="bip32_extended_private_key",
    name="BIP-32 Extended Private Key (xprv)",
    description=(
        "Hierarchical-deterministic wallet extended private key — a"
        " Base58Check string of 111 characters that opens with a version"
        " prefix ending in 'prv': 'xprv' / 'tprv' (BIP-32 mainnet / testnet)"
        " or the SLIP-132 variants 'yprv', 'zprv', 'Yprv', 'Zprv', 'uprv',"
        " 'vprv', 'Uprv', 'Vprv'. It derives every private key below it, so a"
        " leaked account or master xprv exposes the whole wallet subtree."
        " Public 'xpub'-family keys are not matched."
    ),
    provider="bitcoin",
    severity="critical",
    # BIP-32 serialization: 78-byte payload + 4-byte checksum, Base58Check
    # encoded to 111 characters; the 4-byte version yields the readable
    # prefix. Private-key version prefixes from SLIP-0132:
    # https://github.com/satoshilabs/slips/blob/master/slip-0132.md
    # Source: https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki
    regex=re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>[xyzYZtuvUV]prv[1-9A-HJ-NP-Za-km-z]{107})"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=3.5,  # random base58 bodies score ~5.6 bits; masks fall below
    context_keywords=[
        "xprv",
        "tprv",
        "zprv",
        "bip32",
        "extended private key",
        "wallet",
        "derivation",
        "bitcoin",
    ],
    known_test_values={
        # BIP-32 test vector 1 master key (chain m), printed in the
        # specification and copied into countless wallet test suites. Split
        # so no scannable key literal exists in source.
        "xprv" + "9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKm"
        + "PGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
    },
    recommendation=(
        "Move every coin controlled by keys derived from this extended key to"
        " a wallet created from a fresh seed, on every account and chain the"
        " key covers. Extended private keys cannot be revoked; anyone holding"
        " it can derive and spend from all child addresses."
    ),
    tags=["crypto", "bitcoin", "wallet", "bip32", "hd-wallet"],
)


CARDANO_SIGNING_KEY = SecretPattern(
    id="cardano_signing_key",
    name="Cardano Bech32 Signing Key",
    description=(
        "Cardano private signing key in CIP-5 bech32 form: a key-role"
        " human-readable part (root_, acct_, addr_, stake_, policy_, pool_,"
        " drep_, cc_cold_, cc_hot_, cvote_, gen_ ... with an optional"
        " '_shared' segment) ending in 'sk' (32-byte Ed25519 key, 58"
        " characters after '1', or a 64-byte extended key, 109) or 'xsk'"
        " (96-byte extended key per CIP-16, 160 characters), plus the library"
        " forms 'ed25519_sk1' and"
        " 'ed25519e_sk1' (64-byte extended key, 109 characters). Verification"
        " keys ('_vk' / '_xvk') are not matched."
    ),
    provider="cardano",
    severity="critical",
    # HRPs per CIP-0005 (key prefixes table); payload sizes per CIP-0016
    # (32-byte signing key, 96-byte extended signing key):
    # https://github.com/cardano-foundation/CIPs/blob/master/CIP-0016/README.md
    # Bech32 data widths: 32 B -> 52+6, 64 B -> 103+6 (=109), 96 B -> 154+6 (=160).
    # Source: https://github.com/cardano-foundation/CIPs/blob/master/CIP-0005/README.md
    regex=re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>"
        r"(?:(?:root|acct|addr|stake|drep|cc_cold|cc_hot|pool|policy|cvote"
        r"|gen|gen_deleg|gen_utxo)(?:_shared)?_"
        r"(?:sk1(?:[" + _BECH32 + r"]{109}|[" + _BECH32 + r"]{58})"
        r"|xsk1[" + _BECH32 + r"]{160})"
        r"|ed25519_sk1[" + _BECH32 + r"]{58}"
        r"|ed25519e_sk1[" + _BECH32 + r"]{109})"
        r")"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=3.0,  # random bech32 bodies score ~4.7 bits; masks fall below
    context_keywords=[
        "cardano",
        "cardano-cli",
        "cardano-address",
        "signing key",
        "skey",
        "ada",
        "wallet",
    ],
    known_test_values={
        *("addr" + "_sk1" + fill * 58 for fill in ("q", "x")),
        *("root" + "_xsk1" + fill * 160 for fill in ("q", "x")),
    },
    recommendation=(
        "Move all ADA, tokens and delegated stake controlled by this key to"
        " addresses derived from a fresh recovery phrase. If it is a pool,"
        " policy or DRep key, rotate the operational certificate or"
        " registration as the role requires. Signing keys cannot be revoked."
    ),
    tags=["crypto", "cardano", "wallet", "private-key", "bech32"],
)


# ===================================================
# INFURA
# ===================================================

INFURA_API_KEY = SecretPattern(
    id="infura_api_key",
    name="Infura API Key",
    description=(
        "Infura (MetaMask Developer) API key — 32 lowercase hex characters in an"
        " Infura endpoint URL such as https://mainnet.infura.io/v3/<key> or"
        " wss://<network>.infura.io/ws/v3/<key>. The key bills requests to the"
        " project's quota; leaked keys are used to drain request credits. Only the"
        " host-anchored URL form is detected, since a bare 32-hex string is"
        " indistinguishable from an MD5 hash."
    ),
    provider="infura",
    severity="medium",
    # The <network>.infura.io/v3/ (and /ws/v3/) endpoint path is the anchor and the
    # 32-hex project id the key. The ethers.js shared default project id is a known
    # test value.
    # Pattern attribution: Betterleaks MIT (infura-api-key), secondary
    # Format per https://docs.infura.io/
    regex=re.compile(
        r"(?<![A-Za-z0-9.-])"
        r"(?:[a-z0-9-]+\.){1,4}infura\.io/(?:ws/)?v3/"
        r"(?P<secret>[0-9a-f]{32})"
        r"(?![0-9A-Za-z])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,  # host + versioned path carry the precision
    context_keywords=["infura", "INFURA_API_KEY", "INFURA_PROJECT_ID", "ethereum", "web3", "rpc"],
    known_test_values={
        # ethers.js InfuraProvider's shared default project id. Concatenated.
        "84842078b09946638c03" + "157f83405213",
    }
    | {fill * 32 for fill in ("0", "a", "f")},
    recommendation=(
        "Delete or regenerate the key in the Infura / MetaMask Developer dashboard,"
        " restrict the new key with allowlists (origins, contract addresses) and a"
        " daily request cap, and keep it out of client bundles."
    ),
    tags=["payment", "infura", "crypto", "blockchain", "rpc", "api-key"],
)


# ===================================================
# STELLAR SECRET SEED (2026-12-18)
# ===================================================
# A Stellar secret seed is the SEP-23 strkey encoding of an account's 32-byte
# ED25519 seed: version byte 18<<3 + seed + 2-byte CRC16-XModem checksum,
# 35 bytes = exactly 56 RFC 4648 base32 characters, no padding. The version
# byte encodes to a leading 'S'; its low three bits are 0, so the second
# character carries only the top two seed bits and is always A-D. Whoever
# holds the seed controls the account and every asset in it.
# The one-character prefix collides with any 56-char uppercase base32 token,
# so this detector is context-gated: a Stellar label (stellar, secret seed,
# secret key, horizon, soroban, fromSecret) must sit on the same line, before
# or after the value. The engine has no per-pattern validator hook, so the
# CRC16 checksum is NOT verified here; the label is the only gate.
# The (?i:...) scope covers the label only; the seed body stays uppercase.
# confidence_base 0.85 is the floor that keeps real seeds above the
# FP-wordlist band; not anchored enough for auto-merge (human tier).

STELLAR_SECRET_SEED = SecretPattern(
    id="stellar_secret_seed",
    name="Stellar Secret Seed",
    description=(
        "Stellar account secret seed — a SEP-23 strkey: 'S', then A-D, then 54"
        " base32 characters [A-Z2-7] (56 in all). Signs transactions for the"
        " Stellar account and controls all of its funds. The one-letter prefix"
        " is generic, so the detector only fires when a Stellar label"
        " (stellar, secret seed, secret key, horizon, soroban, fromSecret) is"
        " on the same line."
    ),
    provider="stellar",
    severity="critical",
    # Format per https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0023.md
    regex=re.compile(
        r"(?:"
        r"(?i:stellar|secret[_ -]?seed|secret[_ -]?key|horizon|soroban|fromSecret)"
        r"[^\n]{0,120}?"
        r"|(?=S[A-D][A-Z2-7]{54}[^\n]{0,100}?"
        r"(?i:stellar|secret[_ -]?seed|secret[_ -]?key|horizon|soroban|fromSecret)))"
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>S[A-D][A-Z2-7]{54})"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.85,  # 1-char prefix; the Stellar label is the gate
    entropy_threshold=0.0,
    context_keywords=[
        "stellar",
        "secret_seed",
        "STELLAR_SECRET",
        "Keypair",
        "horizon",
        "soroban",
    ],
    known_test_values={
        # Strkey of the all-zero / all-0xFF seed (placeholders), built by
        # concatenation so no contiguous seed literal sits in source.
        "S" + "A" * 51 + "BSU2",
        "SD" + "7" * 50 + "67Q6",
    },
    recommendation=(
        "Treat the account as compromised: create a new keypair, move every"
        " balance and trustline to it (or add a new signer and set this key's"
        " weight to 0 with a SetOptions operation), then update every caller"
        " from a secret manager or environment variable. Keep seeds out of"
        " code, logs and public repositories."
    ),
    tags=["payment", "stellar", "crypto", "wallet", "private-key"],
)


# ===================================================
# BREX — USER TOKEN (2026-12-21)
# ===================================================

# Brex user tokens are the bearer credential for the Brex API (cards,
# expenses, payments, transfers, team). Brex's own authentication guide shows
# a full-width example: the literal 'bxt_' prefix followed by 36 alphanumeric
# characters (40 total). Brex publishes no regex; the fixed 36 width is taken
# from that example (a second independently observed sample has the same
# width). Guards refuse [A-Za-z0-9_] on both sides, so a longer alphanumeric
# run matches NOTHING rather than being truncated.
#
# The four-character prefix plus a fixed 36-character body is
# self-identifying, so there is no context or entropy gate
# (confidence_base 0.95, above the 0.85 FP-wordlist gate; placeholders are
# registered as known_test_values instead). Severity critical: the token can
# move money and issue cards.

BREX_USER_TOKEN = SecretPattern(
    id="brex_user_token",
    name="Brex User Token",
    description=(
        "Brex API user token — the literal 'bxt_' prefix followed by exactly 36"
        " alphanumeric characters. Sent as a Bearer token to the Brex API, where"
        " it can read and act on cards, expenses, payments, transfers and team"
        " members within the scopes it was granted."
    ),
    provider="brex",
    severity="critical",
    # Prefix and 36-character width per the full-width example in Brex's own
    # API authentication guide. Guards ours.
    # Source: https://developer.brex.com/guides/authentication.md
    regex=re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>bxt_[A-Za-z0-9]{36})"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # 'bxt_' prefix + fixed 36 width carry the precision
    context_keywords=[
        "brex",
        "BREX_API_TOKEN",
        "BREX_TOKEN",
        "BREX_API_KEY",
        "user_token",
        "Authorization",
    ],
    known_test_values={
        # The example token printed in Brex's own authentication guide. Built
        # by concatenation so no contiguous key-shaped literal sits in source.
        "bx" + "t_" + "jBWQLZXtu1f4" + "sVT6UjaWPp7G" + "h9nVGjzEZgRX",
    }
    | {
        # Single-character masks — how redacted configs render this token.
        "bx" + "t_" + fill * 36
        for fill in ("x", "X", "0", "a")
    },
    recommendation=(
        "Revoke this user token in the Brex dashboard (Developer > Settings) and"
        " create a replacement with the narrowest scopes needed, then update"
        " every integration or CI secret that uses it. Review recent card,"
        " expense, payment and transfer activity for anything unexpected."
    ),
    tags=["payment", "fintech", "brex"],
)


MIDDAY_API_KEY = SecretPattern(
    id="midday_api_key",
    name="Midday API Key",
    description=(
        "Midday API key — the literal 'mid_' prefix followed by exactly 64"
        " lowercase hexadecimal characters, 68 characters in all. Sent as a Bearer"
        " token to the Midday API and grants access to the team's financial data,"
        " within the scopes chosen for the key."
    ),
    provider="midday",
    severity="high",
    # generateApiKey() in the vendor's own api-keys.ts returns 'mid_' +
    # randomBytes(32).toString("hex"); isValidApiKeyFormat() checks length 68.
    # Independently authored; no third-party detector consulted, no code copied.
    # Source: https://github.com/midday-ai/midday/blob/main/packages/db/src/utils/api-keys.ts
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>mid_[0-9a-f]{64})"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # vendor prefix plus fixed 64-hex body carries the precision
    context_keywords=[
        "midday",
        "MIDDAY_API_KEY",
        "MIDDAY_API_TOKEN",
        "api key",
        "Bearer",
    ],
    known_test_values={
        # Single-character masks. Built by concatenation so no scannable key
        # literal exists in source.
        "mid" + "_" + fill * 64
        for fill in ("0", "1", "a", "f")
    },
    recommendation=(
        "Revoke the key in Midday's API key settings and create a new one with only"
        " the scopes it needs, then update every script and integration that used"
        " it. Review the team's financial data for access or changes you did not"
        " make."
    ),
    tags=["payment", "midday", "finance", "api-key"],
)


register(
    STRIPE_LIVE_SECRET_KEY,
    STRIPE_TEST_SECRET_KEY,
    STRIPE_LIVE_PUBLISHABLE_KEY,
    STRIPE_WEBHOOK_SECRET,
    STRIPE_RESTRICTED_KEY,
    PAYPAL_CLIENT_SECRET,
    SQUARE_ACCESS_TOKEN,
    # 2026-10-26 — Square OAuth application secrets (sq0csp- / sandbox-sq0cs[bp]-)
    # and the legacy sq0atp- personal access token.
    SQUARE_PRODUCTION_APPLICATION_SECRET,
    SQUARE_SANDBOX_APPLICATION_SECRET,
    SQUARE_LEGACY_ACCESS_TOKEN,
    CREDIT_CARD_NUMBER,
    SHOPIFY_ACCESS_TOKEN,
    SHOPIFY_CUSTOM_TOKEN,
    SHOPIFY_PRIVATE_TOKEN,
    SHOPIFY_SHARED_SECRET,
    ETHEREUM_PRIVATE_KEY,
    BITCOIN_WIF_KEY,
    RAZORPAY_KEY,
    FLUTTERWAVE_SECRET_KEY,
    ETHERSCAN_API_KEY,
    GOCARDLESS_ACCESS_TOKEN,
    WISE_API_TOKEN,
    # Batch 7 — shipping / travel / logistics (2026-06-18)
    EASYPOST_API_KEY,
    DUFFEL_ACCESS_TOKEN,
    SHIPPO_API_TOKEN,
    # Batch 8 — vendor-sourced patterns (2026-06-22)
    PADDLE_API_KEY,
    ASAAS_API_TOKEN,
    # Batch 10 — vendor-sourced patterns (2026-07-06)
    MIDTRANS_SERVER_KEY,
    # 2026-07-20 — Checkout.com secret key (vendor sourced, Stripe-collision guarded)
    CHECKOUT_COM_SECRET_KEY,
    # 2026-07-24 — Xendit secret API key (vendor sourced, prefix-anchored)
    XENDIT_SECRET_API_KEY,
    # 2026-07-26 — Mercado Pago access token (vendor sourced, 4-segment structure)
    MERCADOPAGO_ACCESS_TOKEN,
    # 2026-07-27 — Polar access tokens (vendor generator sourced, fixed 43-char body)
    POLAR_PERSONAL_ACCESS_TOKEN,
    POLAR_ORGANIZATION_ACCESS_TOKEN,
    POLAR_OAUTH2_CLIENT_SECRET,
    # 2026-10-01 — Polar OAuth2 access / refresh token (polar_at_/polar_rt_ + [uo]_)
    POLAR_OAUTH2_ACCESS_TOKEN,
    # 2026-12-13 — Polar customer session token ('polar_cst_' + 43 base62,
    #              1-hour Customer Portal credential; vendor generator sourced)
    POLAR_CUSTOMER_SESSION_TOKEN,
    # 2026-12-14 — Polar OAuth2 client registration token (polar_crt_ + 43 base62)
    POLAR_CLIENT_REGISTRATION_TOKEN,
    # 2026-07-27 — Mercury production API token (vendor sourced, '_yrucrem' anchor)
    MERCURY_PRODUCTION_API_TOKEN,
    # 2026-08-03 — Ramp API client secret ('ramp_sec_' + fixed 48-char body)
    RAMP_CLIENT_SECRET,
    # 2026-08-11 — Braintree production OAuth access token
    #              ('access_token$production$' literal anchor)
    BRAINTREE_OAUTH_ACCESS_TOKEN,
    # 2026-08-13 — Mollie API keys, split by mode: test_ is structural,
    #              live_ is Mollie-context-gated to avoid cross-firing
    #              with GOCARDLESS_ACCESS_TOKEN (also live_ + alnum).
    MOLLIE_TEST_API_KEY,
    MOLLIE_LIVE_API_KEY,
    # 2026-09-07 — Plaid access token ('access-<environment>-<UUID>'),
    # the long-lived per-Item bank credential; all three environment
    # literals kept because retired 'development' tokens still exist.
    PLAID_ACCESS_TOKEN,
    # 2026-10-05 — WooCommerce REST API consumer secret ('cs_' + exactly
    # 40 lowercase hex, from the vendor's own wc_rand_hash()).
    WOOCOMMERCE_CONSUMER_SECRET,
    # 2026-10-05 — Rainforest Pay API key ('apikey_' / 'sbx_apikey_' + 64
    # lowercase hex; vendor docs). Left guard keeps it out of Paddle keys.
    RAINFOREST_PAY_API_KEY,
    # 2026-10-08 — Cashfree Payments secret key ('cfsk_ma_prod_' /
    # 'cfsk_ma_test_' + 32 hex + '_' + 8 hex; prefix per an integrator doc).
    CASHFREE_SECRET_KEY,
    # 2026-11-16 — Nostr nsec private key (NIP-19 bech32, 'nsec1' + 58),
    # BIP-32 / SLIP-132 extended private key ('xprv'-family + 107 base58),
    # Cardano CIP-5 bech32 signing key ('*_sk1' / '*_xsk1' / 'ed25519e_sk1').
    NOSTR_NSEC_PRIVATE_KEY,
    BIP32_EXTENDED_PRIVATE_KEY,
    CARDANO_SIGNING_KEY,
    # 2026-12-07 — Infura API key (32 lowercase hex) in an *.infura.io/v3/ or
    # /ws/v3/ endpoint URL; the bare keyword-gated form is out of scope.
    INFURA_API_KEY,
    # 2026-12-18 — Stellar secret seed (SEP-23 strkey 'S' + [A-D] + 54 base32;
    # 1-char prefix, so context-gated on a same-line Stellar label).
    STELLAR_SECRET_SEED,
    # 2026-12-21 — Brex user token ('bxt_' + 36 alphanumeric; width per the
    # full-width example in the vendor's own authentication guide).
    BREX_USER_TOKEN,
    # 2026-12-31 — Midday API key ('mid_' + 64 lowercase hex = 68 chars; per
    # the vendor's own generateApiKey()).
    MIDDAY_API_KEY,
)
