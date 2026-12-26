"""
ClassiFinder — AI / LLM Provider Patterns

Patterns for OpenAI, Anthropic, and Cohere API keys.
AI service secrets increased 81% year-over-year in 2025 (GitGuardian report).
These are critical severity -- a leaked key gives direct access to billable
API usage and potentially sensitive model interactions.

Pattern design notes:
- OpenAI keys use sk- prefix. Legacy keys are alphanumeric; current project
  (sk-proj-), service-account (sk-svcacct-) and admin (sk-admin-) keys embed
  T3BlbkFJ and contain - and _ in the body. All formats are detected.
- Anthropic keys use sk-ant- prefix, highly distinctive.
- Cohere keys are 40-char alphanumeric strings with no reliable prefix, so we
  rely on context keywords (COHERE_API_KEY, cohere, etc.) for confidence.
"""

import base64
import re

from .registry import SecretPattern, register

# ===================================================
# OPENAI
# ===================================================

OPENAI_API_KEY = SecretPattern(
    id="openai_api_key",
    name="OpenAI API Key",
    description=(
        "OpenAI API key starting with sk- prefix (legacy, sk-proj-, sk-svcacct-,"
        " sk-admin-). Grants access to GPT models, DALL-E, embeddings, and other"
        " OpenAI services; admin keys also manage org keys, users, and billing."
    ),
    provider="openai",
    severity="critical",
    # Independently authored — sk- prefix derived from OpenAI API documentation.
    # Branch 1: current keys embed the literal T3BlbkFJ (base64 "OpenAI") and use a
    # url-safe body ([A-Za-z0-9_-]), with optional proj-/svcacct-/admin- scope.
    # Format per https://github.com/gitleaks/gitleaks/blob/master/cmd/generate/config/rules/openai.go (MIT)
    # Branch 2: legacy alphanumeric sk- / sk-proj- keys.
    # Left guard (2026-11-02): neither branch had a left boundary, so a key with
    # a longer prefix ending in 'sk-' (Cerebras 'csk-') was reported as OpenAI.
    regex=re.compile(
        r"(?<![A-Za-z0-9])"
        r"(?P<secret>sk-(?:(?:proj|svcacct|admin)-)?[A-Za-z0-9_-]{20,100}T3BlbkFJ"
        r"[A-Za-z0-9_-]{20,100}(?![A-Za-z0-9_-])"
        r"|sk-(?:proj-)?[a-zA-Z0-9]{32,}(?![a-zA-Z0-9]))",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=3.0,
    context_keywords=["openai", "OPENAI_API_KEY", "openai_key", "gpt", "chatgpt", "api_key"],
    known_test_values={
        "sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        "sk-proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    },
    recommendation=(
        "Revoke this key immediately in the OpenAI Dashboard under API Keys."
        " Generate a new key and update your application."
        " Audit usage for unauthorized charges."
    ),
    tags=["ai", "openai", "llm"],
)


# ===================================================
# ANTHROPIC
# ===================================================

ANTHROPIC_API_KEY = SecretPattern(
    id="anthropic_api_key",
    name="Anthropic API Key",
    description=("Anthropic API key starting with sk-ant- prefix. Grants access to Claude models."),
    provider="anthropic",
    severity="critical",
    # Format per Anthropic Console (sk-ant-api<NN>- prefix is vendor-published).
    # Independently authored — broader than Betterleaks's stricter
    # `sk-ant-api03-...{93}AA` form to catch legacy/variant key shapes.
    regex=re.compile(
        r"(?P<secret>sk-ant-api[0-9]{2}-[a-zA-Z0-9\-_]{32,})"
        r"(?![a-zA-Z0-9\-_])",
        re.ASCII,
    ),
    confidence_base=0.97,  # sk-ant- prefix is highly distinctive
    entropy_threshold=0.0,
    context_keywords=["anthropic", "ANTHROPIC_API_KEY", "claude", "api_key"],
    known_test_values=set(),
    recommendation=(
        "Revoke this key immediately in the Anthropic Console under API Keys."
        " Generate a new key and update your application."
    ),
    tags=["ai", "anthropic", "llm"],
)


# ===================================================
# COHERE
# ===================================================

COHERE_API_KEY = SecretPattern(
    id="cohere_api_key",
    name="Cohere API Key",
    description=(
        "Cohere API key. A 40-character alphanumeric string, typically found"
        " near COHERE_API_KEY or cohere context keywords."
    ),
    provider="cohere",
    severity="high",
    # Independently authored — context-gated 40-char format; no verbatim external source
    regex=re.compile(
        r"(?:"
        r"(?:COHERE_API_KEY|cohere.*api.*key|cohere.*key)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>[a-zA-Z0-9]{40})"
        r"(?![a-zA-Z0-9])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.75,  # no distinctive prefix, relies on context
    entropy_threshold=3.5,
    context_keywords=[
        "cohere",
        "COHERE_API_KEY",
        "cohere_key",
        "embed",
        "rerank",
    ],
    known_test_values=set(),
    recommendation=(
        "Revoke this key in the Cohere Dashboard under API Keys."
        " Generate a new key and update your application."
    ),
    tags=["ai", "cohere", "llm"],
)


# ===================================================
# HUGGINGFACE
# ===================================================

HUGGINGFACE_TOKEN = SecretPattern(
    id="huggingface_token",
    name="HuggingFace Token",
    description=(
        "HuggingFace user access token with hf_ prefix."
        " Grants access to model repos, datasets, and Inference API."
    ),
    provider="huggingface",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (betterleaks.toml:3248) — hf_ vendor prefix
    regex=re.compile(
        r"(?P<secret>hf_[A-Za-z0-9]{34,})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=[
        "huggingface",
        "hugging_face",
        "HF_TOKEN",
        "hf_token",
        "HUGGINGFACE_TOKEN",
        "transformers",
    ],
    known_test_values={
        "hf_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    },
    recommendation=(
        "Revoke this token at huggingface.co/settings/tokens."
        " Generate a new token with minimal required permissions."
    ),
    tags=["ai", "huggingface", "ml"],
)


# Batch 4 Part 1.8 — HuggingFace organization API token (2026-05-21)
# Body shape from Betterleaks MIT cmd/generate/config/rules/huggingface.go.
# Note: charset is letters-only (no digits, no special chars) — 34 chars
# after the api_org_ prefix.

HUGGINGFACE_ORGANIZATION_API_TOKEN = SecretPattern(
    id="huggingface_organization_api_token",
    name="HuggingFace Organization API Token",
    description=(
        "HuggingFace organization-scoped API token with api_org_ prefix (34 letters)."
        " Grants access to organization-owned model repos, datasets, and Inference API."
        " Higher privilege than user tokens — treat as critical."
    ),
    provider="huggingface",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (cmd/generate/config/rules/huggingface.go) — api_org_ prefix.
    # Charset is letters-only per BL observation (no digits in the body).
    regex=re.compile(
        r"(?P<secret>api_org_[A-Za-z]{34})"
        r"(?![A-Za-z])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=[
        "huggingface", "hugging_face", "HF_ORG_TOKEN", "transformers", "api_org",
    ],
    known_test_values=set(),
    recommendation=(
        "Revoke this organization token at huggingface.co/organizations/<org>/settings/tokens."
        " Organization tokens carry broader permissions than user tokens."
    ),
    tags=["ai", "huggingface", "ml", "organization"],
)


# ===================================================
# REPLICATE
# ===================================================

REPLICATE_API_TOKEN = SecretPattern(
    id="replicate_api_token",
    name="Replicate API Token",
    description=(
        "Replicate API token with r8_ prefix."
        " Grants access to run AI models on Replicate's infrastructure."
    ),
    provider="replicate",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (betterleaks.toml:4168) — r8_ vendor prefix
    regex=re.compile(
        r"(?P<secret>r8_[A-Za-z0-9]{36,})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=[
        "replicate",
        "REPLICATE_API_TOKEN",
        "replicate_token",
    ],
    known_test_values=set(),
    recommendation=(
        "Revoke this token at replicate.com/account/api-tokens."
        " Generate a new token and update your application."
    ),
    tags=["ai", "replicate", "ml"],
)


# ===================================================
# GROQ
# ===================================================

GROQ_API_KEY = SecretPattern(
    id="groq_api_key",
    name="Groq API Key",
    description=(
        "Groq API key with gsk_ prefix. Grants access to Groq's fast inference API for LLMs."
    ),
    provider="groq",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (betterleaks.toml:3146) — gsk_ vendor prefix
    regex=re.compile(
        r"(?P<secret>gsk_[A-Za-z0-9]{52,})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=[
        "groq",
        "GROQ_API_KEY",
        "groq_key",
    ],
    known_test_values=set(),
    recommendation=(
        "Revoke this key at console.groq.com/keys. Generate a new key and update your application."
    ),
    tags=["ai", "groq", "llm"],
)


# ===================================================
# DEEPSEEK
# ===================================================

DEEPSEEK_API_KEY = SecretPattern(
    id="deepseek_api_key",
    name="DeepSeek API Key",
    description=(
        "DeepSeek API key with sk- prefix and 32 lowercase alphanumeric characters."
        " Shares the sk- prefix with OpenAI but uses shorter, hex-like values."
        " Detected only when DeepSeek context keywords are present."
    ),
    provider="deepseek",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (betterleaks.toml:695) — sk- + DeepSeek context
    regex=re.compile(
        r"(?:"
        r"(?:DEEPSEEK_API_KEY|deepseek.*api.*key|deepseek.*key|deepseek)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>sk-[a-f0-9]{32})"
        r"(?![a-f0-9])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.92,
    entropy_threshold=3.0,
    context_keywords=[
        "deepseek",
        "DEEPSEEK_API_KEY",
        "deepseek_key",
    ],
    known_test_values=set(),
    recommendation=(
        "Revoke this key at platform.deepseek.com under API Keys."
        " Generate a new key and update your application."
    ),
    tags=["ai", "deepseek", "llm"],
)


# ===================================================
# XAI (GROK)
# ===================================================

XAI_API_KEY = SecretPattern(
    id="xai_api_key",
    name="xAI API Key",
    description="xAI (Grok) API key with xai- prefix. Grants access to Grok language models.",
    provider="xai",
    severity="critical",
    # Pattern attribution: Betterleaks MIT (betterleaks.toml:4956) — xai- vendor prefix
    regex=re.compile(
        r"(?P<secret>xai-[A-Za-z0-9]{20,})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=["xai", "grok", "XAI_API_KEY", "xai_key"],
    known_test_values=set(),
    recommendation="Revoke this key at console.x.ai under API Keys.",
    tags=["ai", "xai", "llm"],
)


# ===================================================
# ELEVENLABS
# ===================================================

ELEVENLABS_API_KEY = SecretPattern(
    id="elevenlabs_api_key",
    name="ElevenLabs API Key",
    description=(
        "ElevenLabs API key, a 32-character hex string."
        " Detected when preceded by ElevenLabs-specific context keywords."
    ),
    provider="elevenlabs",
    severity="high",
    # Pattern attribution: secrets-patterns-db CC-BY-4.0 — context-gated [a-f0-9]{32}
    regex=re.compile(
        r"(?:"
        r"(?:ELEVENLABS_API_KEY|ELEVEN_LABS_API_KEY|xi-api-key|elevenlabs.*key)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>[a-f0-9]{32})"
        r"(?![a-f0-9])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.75,
    entropy_threshold=3.5,
    context_keywords=["elevenlabs", "eleven_labs", "xi-api-key", "text_to_speech", "tts"],
    known_test_values=set(),
    recommendation="Revoke this key at elevenlabs.io under Profile > API Keys.",
    tags=["ai", "elevenlabs", "tts"],
)


# ===================================================
# ASSEMBLYAI
# ===================================================

ASSEMBLYAI_API_KEY = SecretPattern(
    id="assemblyai_api_key",
    name="AssemblyAI API Key",
    description=(
        "AssemblyAI API key, a 32-character hex string."
        " Detected when preceded by AssemblyAI-specific context keywords."
    ),
    provider="assemblyai",
    severity="high",
    # Pattern attribution: secrets-patterns-db CC-BY-4.0 — context-gated [a-f0-9]{32}
    regex=re.compile(
        r"(?:"
        r"(?:ASSEMBLYAI_API_KEY|ASSEMBLY_AI_KEY|assemblyai.*key)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>[a-f0-9]{32})"
        r"(?![a-f0-9])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.75,
    entropy_threshold=3.5,
    context_keywords=["assemblyai", "assembly_ai", "transcription", "speech_to_text"],
    known_test_values=set(),
    recommendation="Revoke this key at assemblyai.com under Account > API Keys.",
    tags=["ai", "assemblyai", "stt"],
)


# ===================================================
# DEEPGRAM
# ===================================================

DEEPGRAM_API_KEY = SecretPattern(
    id="deepgram_api_key",
    name="Deepgram API Key",
    description=(
        "Deepgram API key, a 40-character hex string."
        " Detected when preceded by Deepgram-specific context keywords."
    ),
    provider="deepgram",
    severity="high",
    # Pattern attribution: secrets-patterns-db CC-BY-4.0 — context-gated [a-f0-9]{40}
    regex=re.compile(
        r"(?:"
        r"(?:DEEPGRAM_API_KEY|DEEPGRAM_KEY|deepgram.*key)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>[a-f0-9]{40})"
        r"(?![a-f0-9])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.75,
    entropy_threshold=3.5,
    context_keywords=["deepgram", "DEEPGRAM_API_KEY", "speech", "transcription"],
    known_test_values=set(),
    recommendation="Revoke this key at console.deepgram.com under Settings > API Keys.",
    tags=["ai", "deepgram", "stt"],
)


# ===================================================
# LANGFUSE
# ===================================================

LANGFUSE_SECRET_KEY = SecretPattern(
    id="langfuse_secret_key",
    name="LangFuse Secret Key",
    description=(
        "LangFuse secret key with sk-lf- prefix."
        " Grants access to LangFuse LLM observability."
    ),
    provider="langfuse",
    severity="high",
    # Independently authored — sk-lf- vendor prefix per LangFuse documentation
    regex=re.compile(
        r"(?P<secret>sk-lf-[A-Za-z0-9\-]{20,})"
        r"(?![A-Za-z0-9\-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=["langfuse", "LANGFUSE_SECRET_KEY", "langfuse_key"],
    known_test_values=set(),
    recommendation="Revoke this key at cloud.langfuse.com under Settings > API Keys.",
    tags=["ai", "langfuse", "observability"],
)


# ===================================================
# MISTRAL
# ===================================================

MISTRAL_API_KEY = SecretPattern(
    id="mistral_api_key",
    name="Mistral AI API Key",
    description=(
        "Mistral AI API key, a 32-character alphanumeric string."
        " Detected when preceded by Mistral-specific context keywords."
    ),
    provider="mistral",
    severity="critical",
    # Independently authored — context-gated 32-char format; no verbatim external source
    regex=re.compile(
        r"(?:"
        r"(?:MISTRAL_API_KEY|mistral.*key|mistral.*token)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>[A-Za-z0-9]{32})"
        r"(?![A-Za-z0-9])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.75,
    entropy_threshold=3.5,
    context_keywords=["mistral", "MISTRAL_API_KEY", "mistral_key"],
    known_test_values=set(),
    recommendation="Revoke this key at console.mistral.ai under API Keys.",
    tags=["ai", "mistral", "llm"],
)


# ===================================================
# ANTHROPIC ADMIN (org-level admin keys, distinct from sk-ant-api*)
# ===================================================

ANTHROPIC_ADMIN_API_KEY = SecretPattern(
    id="anthropic_admin_api_key",
    name="Anthropic Admin API Key",
    description=(
        "Anthropic Admin API key with sk-ant-admin01- prefix."
        " Distinct from sk-ant-api* user keys -- grants org-level"
        " administrative access to billing, members, and workspace config."
    ),
    provider="anthropic",
    severity="critical",
    # Pattern attribution: betterleaks v1.0.0 config/betterleaks.toml:197 (MIT)
    #   https://github.com/betterleaks/betterleaks
    # See ATTRIBUTION.md for full license notice.
    regex=re.compile(
        r"(?P<secret>sk-ant-admin01-[a-zA-Z0-9_\-]{93}AA)"
        r"(?![a-zA-Z0-9_\-])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=["sk-ant-admin01", "anthropic", "admin"],
    known_test_values=set(),
    recommendation=(
        "Revoke this admin key immediately in the Anthropic Console under"
        " Organization Settings > API Keys. Audit org membership and billing"
        " for unauthorized changes."
    ),
    tags=["ai", "anthropic", "llm", "admin"],
)


# ===================================================
# AWS BEDROCK (AI service keys, distinct from IAM)
# ===================================================

AWS_BEDROCK_LONG_LIVED_KEY = SecretPattern(
    id="aws_bedrock_long_lived_key",
    name="AWS Bedrock Long-Lived API Key",
    description=(
        "Long-lived AWS Bedrock API key with ABSK prefix."
        " Distinct from IAM access keys -- grants direct access to Bedrock"
        " hosted foundation models (Claude, Llama, Titan, etc.)."
    ),
    provider="aws-bedrock",
    severity="critical",
    # Pattern attribution: betterleaks v1.0.0 config/betterleaks.toml:365 (MIT)
    #   https://github.com/betterleaks/betterleaks
    # See ATTRIBUTION.md for full license notice.
    regex=re.compile(
        r"(?P<secret>ABSK[A-Za-z0-9+/]{109,269}={0,2})"
        r"(?![A-Za-z0-9+/=])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=3.0,
    context_keywords=["absk", "bedrock", "aws_bedrock", "BEDROCK_API_KEY"],
    known_test_values=set(),
    recommendation=(
        "Revoke this Bedrock API key in the AWS Console under Bedrock >"
        " API keys. Rotate and audit model invocation logs for unauthorized usage."
    ),
    tags=["ai", "aws", "bedrock", "llm"],
)


AWS_BEDROCK_SHORT_LIVED_KEY = SecretPattern(
    id="aws_bedrock_short_lived_key",
    name="AWS Bedrock Short-Lived API Key",
    description=(
        "Short-lived AWS Bedrock API key. Begins with bedrock-api-key-"
        " followed by the literal base64 of bedrock.amazonaws.com -- a"
        " near-zero-FP signal."
    ),
    provider="aws-bedrock",
    severity="critical",
    # Pattern attribution: betterleaks v1.0.0 config/betterleaks.toml:375 (MIT)
    #   https://github.com/betterleaks/betterleaks
    # Extended with trailing [A-Za-z0-9+/=]+ to capture the full key body.
    # See ATTRIBUTION.md for full license notice.
    regex=re.compile(
        r"(?P<secret>bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t[A-Za-z0-9+/=]+)"
        r"(?![A-Za-z0-9+/=])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=3.0,
    context_keywords=["bedrock-api-key-", "bedrock", "aws_bedrock"],
    known_test_values=set(),
    recommendation=(
        "Short-lived Bedrock keys expire automatically but should still"
        " be rotated immediately if exposed. Audit Bedrock model invocation logs."
    ),
    tags=["ai", "aws", "bedrock", "llm"],
)


# ===================================================
# VERCEL AI GATEWAY (distinct from generic Vercel tokens)
# ===================================================

VERCEL_AI_GATEWAY_KEY = SecretPattern(
    id="vercel_ai_gateway_key",
    name="Vercel AI Gateway Key",
    description=(
        "Vercel AI Gateway API key with vck_ prefix. Routes inference to"
        " OpenAI, Anthropic, and other providers via Vercel's AI Gateway --"
        " exposes downstream AI billing."
    ),
    provider="vercel",
    severity="critical",
    # Pattern attribution: betterleaks v1.0.0 config/betterleaks.toml:4748 (MIT)
    #   https://github.com/betterleaks/betterleaks
    # See ATTRIBUTION.md for full license notice.
    regex=re.compile(
        r"(?P<secret>vck_[A-Za-z0-9_\-]{56})"
        r"(?![A-Za-z0-9_\-])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=3.5,
    context_keywords=["vck_", "vercel", "ai-gateway", "ai_gateway", "AI_GATEWAY_API_KEY"],
    known_test_values=set(),
    recommendation=(
        "Revoke this key in the Vercel dashboard under AI Gateway > API Keys."
        " Audit downstream model usage for unauthorized inference charges."
    ),
    tags=["ai", "vercel", "gateway", "llm"],
)


# ===================================================
# WEIGHTS & BIASES (ML experiment tracking)
# ===================================================

WEIGHTS_AND_BIASES_V1_KEY = SecretPattern(
    id="weights_and_biases_v1_key",
    name="Weights & Biases v1 API Key",
    description=(
        "Weights & Biases v1 API key with wandb_v1_ prefix."
        " Grants access to ML experiment tracking, artifact storage, and"
        " model registry."
    ),
    provider="wandb",
    severity="high",
    # Pattern attribution: betterleaks v1.0.0 config/betterleaks.toml:4930 (MIT)
    #   https://github.com/betterleaks/betterleaks
    # See ATTRIBUTION.md for full license notice.
    regex=re.compile(
        r"(?P<secret>wandb_v1_[A-Za-z0-9_]{77})"
        r"(?![A-Za-z0-9_])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=3.5,
    context_keywords=["wandb_v1_", "wandb", "WANDB_API_KEY", "weights_and_biases"],
    known_test_values=set(),
    recommendation=(
        "Revoke this key at wandb.ai/authorize. Audit experiment, artifact,"
        " and model registry access for unauthorized changes."
    ),
    tags=["ai", "wandb", "ml", "experiment-tracking"],
)


# ===================================================
# LANGSMITH
# ===================================================

LANGSMITH_API_KEY = SecretPattern(
    id="langsmith_api_key",
    name="LangSmith API Key",
    description=(
        "LangSmith API key with lsv2_pt_ or lsv2_sk_ prefix (32 lowercase alphanumeric chars)."
        " Grants access to LangSmith LLM observability and tracing."
    ),
    provider="langsmith",
    severity="high",
    # Independently authored — lsv2_pt_/lsv2_sk_ vendor-published prefix per LangSmith
    # API key documentation (https://docs.smith.langchain.com/how_to_guides/setup/create_account_api_key).
    regex=re.compile(
        r"(?P<secret>lsv2_(?:pt|sk)_[a-z0-9]{32})"
        r"(?![a-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=["langsmith", "LANGSMITH_API_KEY", "langchain", "lsv2"],
    known_test_values=set(),
    recommendation=(
        "Revoke this key in the LangSmith Settings page under API Keys."
        " Generate a new key and update your tracing configuration."
    ),
    tags=["ai", "langsmith", "observability"],
)


# ===================================================
# CLARIFAI
# ===================================================

CLARIFAI_PAT = SecretPattern(
    id="clarifai_pat",
    name="Clarifai Personal Access Token",
    description=(
        "Clarifai Personal Access Token (PAT), a 32-character hex string."
        " Detected when preceded by Clarifai-specific context keywords."
        " Grants access to Clarifai computer vision and AI models."
    ),
    provider="clarifai",
    severity="high",
    # Independently authored — context-gated 32-char hex per Clarifai API documentation
    # (https://docs.clarifai.com/clarifai-basics/authentication/authorize).
    regex=re.compile(
        r"(?:"
        r"(?:CLARIFAI_PAT|CLARIFAI_API_KEY|clarifai.*token|clarifai.*key|clarifai.*pat)"
        r"[\s]*[=:\"'\s]+"
        r")"
        r"(?P<secret>[a-f0-9]{32})"
        r"(?![a-f0-9])",
        re.ASCII | re.IGNORECASE,
    ),
    confidence_base=0.80,
    entropy_threshold=3.5,
    context_keywords=["clarifai", "CLARIFAI_PAT", "CLARIFAI_API_KEY"],
    known_test_values=set(),
    recommendation=(
        "Revoke this PAT at clarifai.com under Account Settings > Security > Personal Access Tokens."
        " Generate a new token with minimal required scopes."
    ),
    tags=["ai", "clarifai", "vision"],
)


# ===================================================
# OPENROUTER
# ===================================================

OPENROUTER_API_KEY = SecretPattern(
    id="openrouter_api_key",
    name="OpenRouter API Key",
    description=(
        "OpenRouter API key with sk-or-v1- prefix. Grants access to OpenRouter's"
        " unified inference API spanning 100+ models — leaked keys incur usage charges."
    ),
    provider="openrouter",
    severity="high",
    # Independently authored — sk-or-v1- vendor-published prefix per OpenRouter
    # authentication docs (https://openrouter.ai/docs/api/reference/authentication).
    # The hyphenated infix keeps it disjoint from openai_api_key (alphanumeric body).
    regex=re.compile(
        r"(?P<secret>sk-or-v1-[a-zA-Z0-9]{32,})"
        r"(?![a-zA-Z0-9])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,
    context_keywords=["openrouter", "OPENROUTER_API_KEY", "sk-or-v1"],
    known_test_values=set(),
    recommendation=(
        "Revoke this key in the OpenRouter dashboard under Keys."
        " Generate a new key and update your configuration."
    ),
    tags=["ai", "openrouter", "inference"],
)


# ===================================================
# PERPLEXITY
# ===================================================

PERPLEXITY_API_KEY = SecretPattern(
    id="perplexity_api_key",
    name="Perplexity API Key",
    description=(
        "Perplexity API key with pplx- prefix. Grants access to Perplexity's"
        " search-augmented LLM API."
    ),
    provider="perplexity",
    severity="high",
    # Independently authored — pplx- vendor-published prefix per Perplexity
    # API key management docs (https://docs.perplexity.ai/docs/admin/api-key-management).
    regex=re.compile(
        r"(?P<secret>pplx-[a-zA-Z0-9]{32,})"
        r"(?![a-zA-Z0-9])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=["perplexity", "PERPLEXITY_API_KEY", "pplx"],
    known_test_values=set(),
    recommendation=(
        "Revoke this key in the Perplexity API settings."
        " Generate a new key and update your configuration."
    ),
    tags=["ai", "perplexity", "inference"],
)


# ===================================================
# ANYSCALE
# ===================================================

ANYSCALE_API_KEY = SecretPattern(
    id="anyscale_api_key",
    name="Anyscale API Key",
    description=(
        "Anyscale API key with esecret_ prefix. Grants access to Anyscale"
        " inference and compute services."
    ),
    provider="anyscale",
    severity="high",
    # Independently authored — esecret_ vendor-published prefix per Anyscale
    # authentication docs (https://docs.anyscale.com/endpoints/text-generation/authenticate/).
    # Distinct from notion_api_key (secret_ prefix; Notion regex carries a left boundary).
    regex=re.compile(
        r"(?P<secret>esecret_[a-zA-Z0-9]{16,})"
        r"(?![a-zA-Z0-9])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=["anyscale", "ANYSCALE_API_KEY", "esecret"],
    known_test_values=set(),
    recommendation=(
        "Revoke this key in the Anyscale console under API Keys."
        " Generate a new key and update your configuration."
    ),
    tags=["ai", "anyscale", "inference"],
)


# ===================================================
# BRAINTRUST
# ===================================================

BRAINTRUST_API_KEY = SecretPattern(
    id="braintrust_api_key",
    name="Braintrust Service Token",
    description=(
        "Braintrust service token with bt-st- prefix. Grants programmatic access"
        " to Braintrust LLM eval and observability. (User keys use the generic sk-"
        " prefix and surface as openai_api_key; only service tokens are matched here.)"
    ),
    provider="braintrust",
    severity="high",
    # Independently authored — bt-st- vendor-published service-token prefix per Braintrust
    # authentication docs (https://www.braintrust.dev/docs/reference/platform/authentication).
    regex=re.compile(
        r"(?P<secret>bt-st-[a-zA-Z0-9]{16,})"
        r"(?![a-zA-Z0-9])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=["braintrust", "BRAINTRUST_API_KEY", "bt-st"],
    known_test_values=set(),
    recommendation=(
        "Revoke this service token in the Braintrust settings under API Keys."
        " Generate a new token and update your configuration."
    ),
    tags=["ai", "braintrust", "observability"],
)


# ===================================================
# RUNPOD
# ===================================================

RUNPOD_API_KEY = SecretPattern(
    id="runpod_api_key",
    name="RunPod API Key",
    description=(
        "RunPod API key with rpa_ prefix. Grants access to RunPod GPU cloud"
        " resources — leaked keys can incur compute charges."
    ),
    provider="runpod",
    severity="high",
    # Independently authored — rpa_ vendor-published prefix per RunPod scoped-API-keys
    # announcement (https://www.runpod.io/blog/scoped-api-keys-runpod).
    regex=re.compile(
        r"(?P<secret>rpa_[A-Za-z0-9]{20,})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=["runpod", "RUNPOD_API_KEY", "rpa_"],
    known_test_values=set(),
    recommendation=(
        "Revoke this key in the RunPod console under Settings > API Keys."
        " Generate a new key and update your configuration."
    ),
    tags=["ai", "runpod", "inference"],
)



# ===================================================
# BAIDU (QIANFAN / BCE)
# ===================================================

BAIDU_QIANFAN_BCE_API_KEY = SecretPattern(
    id="baidu_qianfan_bce_api_key",
    name="Baidu Qianfan BCE API Key",
    description=(
        "Baidu Cloud Engine v3 API key, used as the bearer token for the Qianfan"
        " LLM platform and for AppBuilder. Shaped"
        " bce-v3/ALTAK-<21 alphanumerics>/<lowercase hex>, 75 characters in the"
        " observed form. Grants direct access to billable model inference and to"
        " whatever BCE services the issuing account can reach."
    ),
    provider="baidu",
    severity="high",
    # Three fixed segments carry the precision, which is why there is no entropy
    # gate: the literal `bce-v3/`, the literal `ALTAK-` sub-prefix, an
    # exactly-21-character key ID, a `/`, then a lowercase-hex secret. The
    # exactly-21 width is confirmed across four independent public samples; the
    # 40-character tail was measurable on only one unmasked sample, so the tail
    # bound is deliberately tolerant ({32,64}) rather than a hard {40} — the two
    # literal prefixes plus the fixed-width ID already make this a near-zero-FP
    # anchor, so widening the tail costs no precision but survives a re-widened
    # tail instead of silently missing it.
    #
    # Lowercase hex (not alphanumerics) for the tail is also deliberate: it
    # excludes the author-redacted `x`/`X` placeholders that dominate the public
    # corpus, and the exactly-21 requirement on segment 1 excludes Baidu's own
    # masked documentation values (`bce-v3/ALTAK-KZke********/f1d6ee***`).
    # Source: baidubce/bce-qianfan-sdk, python/qianfan/tests/chat_completion_v2_test.py
    #   https://github.com/baidubce/bce-qianfan-sdk
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>bce-v3/ALTAK-[A-Za-z0-9]{21}/[a-f0-9]{32,64})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,
    context_keywords=[
        "baidu",
        "qianfan",
        "bce-v3",
        "QIANFAN_BEARER_TOKEN",
        "APPBUILDER_TOKEN",
        "bce",
    ],
    # Baidu's own SDK test fixture, split so the literal never appears whole in
    # this file (these tokens are widely deployed and secret-scanning partners
    # match on the joined form).
    known_test_values={
        "bce-v3/ALTAK-" + "JZasis7GfnokSLLXykKHj" + "/"
        + "054c2e64c06db4d6019f0dbfc964e90aa3fc3ddd",
    },
    recommendation=(
        "Revoke this API key in the Baidu Cloud console under the Qianfan"
        " ModelBuilder API-key page, issue a replacement, and audit recent"
        " inference usage for unauthorized charges."
    ),
    tags=["ai", "baidu", "qianfan", "llm", "cloud"],
)


# ===================================================
# FIRECRAWL API KEY (2026-09-07)
# ===================================================

# The body width is not measured from sampled keys — it is derived from the
# vendor's own server code. Firecrawl's apps/api/src/lib/parseApi.ts strips a
# leading '^fc-' from the supplied key and then re-inserts UUID dashes with
# /(.{8})(.{4})(.{4})(.{4})(.{12})/ before looking it up, which only makes
# sense if what remains is exactly 32 hexadecimal characters: an undashed
# UUID. So 'fc-' + 32 hex is the vendor's own arithmetic, not an inference.
#
# confidence_base is 0.90 rather than the 0.95 prefix-anchored tier, on
# purpose. 'fc-' is three characters, which is a materially weaker anchor than
# the four-to-nine-character literals that earn 0.95, and 'fc-' followed by an
# MD5 is a plausible cache-filename shape. 0.90 still sits comfortably above
# the 0.85 FP-wordlist gate (scanner.py), so a real key next to the word "test"
# is not silently sunk; the masks are pinned as known_test_values instead.
#
# Severity high rather than critical: the key authenticates Firecrawl's
# scraping and crawling API for the owning account, so a leak is billable
# compute and access to the account's crawl history and stored results, but it
# is not a control-plane credential for anything outside Firecrawl.

FIRECRAWL_API_KEY = SecretPattern(
    id="firecrawl_api_key",
    name="Firecrawl API Key",
    description=(
        "Firecrawl API key — the literal 'fc-' prefix followed by exactly 32"
        " hexadecimal characters (an undashed UUID), 35 in total."
        " Authenticates Firecrawl's scrape, crawl and extract endpoints for the"
        " owning account, so a leaked key means billable compute on someone"
        " else's plan and access to that account's crawl jobs and results."
    ),
    provider="firecrawl",
    severity="high",
    # The 32-hex body is the vendor's own arithmetic: Firecrawl's API server
    # strips '^fc-' from the supplied key and re-inserts UUID dashes with
    # /(.{8})(.{4})(.{4})(.{4})(.{12})/, which pins what remains at exactly 32
    # hexadecimal characters. Guards, confidence and known_test_values are
    # ClassiFinder's own.
    # Source: https://github.com/firecrawl/firecrawl/blob/main/apps/api/src/lib/parseApi.ts
    regex=re.compile(
        r"(?<![0-9A-Za-z_-])"
        r"(?P<secret>fc-[a-f0-9]{32})"
        r"(?![0-9A-Za-z-])",
        re.ASCII,
    ),
    # 0.90 (structural tier), not 0.95: 'fc-' is a three-character anchor and
    # 'fc-' + 32 hex is a plausible cache-filename shape. Still above the 0.85
    # FP-wordlist gate so a real key in a *test* file is never priced down.
    confidence_base=0.90,
    entropy_threshold=0.0,  # masks are pinned below rather than gated on entropy
    context_keywords=[
        "firecrawl",
        "FIRECRAWL_API_KEY",
        "api_key",
        "crawl",
        "scrape",
    ],
    known_test_values={
        # The all-zero and all-f undashed UUIDs, which is how Firecrawl's docs,
        # SDK READMEs and tutorials render a redacted key.
        "fc-" + "0" * 32,
        "fc-" + "f" * 32,
        "fc-" + "a" * 32,
    },
    recommendation=(
        "Revoke this key in the Firecrawl dashboard under API Keys and issue a"
        " replacement. Then check the account's usage and job history for the"
        " exposure window — a leaked key is billable against your plan — and"
        " review any crawl results it could have read, since those may contain"
        " content from private or authenticated targets you crawled."
    ),
    tags=["ai", "firecrawl", "scraping"],
)


HELICONE_API_KEY = SecretPattern(
    id="helicone_api_key",
    name="Helicone API Key",
    description=(
        "Helicone API key — the literal 'sk-helicone' (secret) or 'pk-helicone'"
        " (write-only) prefix, optional '-eu' / '-cp' / '-rl' region and"
        " key-kind segments, then four dash-separated groups of exactly 7"
        " lowercase alphanumerics. Authenticates Helicone's LLM gateway and"
        " observability APIs for the owning organization, whose request logs"
        " hold full prompts and completions."
    ),
    provider="helicone",
    severity="high",
    # Helicone's own worker defines HELICONE_API_KEY_REGEX with explicit
    # sk-helicone-, pk-helicone-, sk-helicone-eu- and pk-helicone-eu- forms, a
    # generalized [sp]k(-helicone)?(-eu)?(-cp)? form, and a rate-limited list
    # with an -rl segment, each followed by 4 x 7 [a-z0-9]. The legacy bare
    # 'sk-' + 4 x 7 form has no anchor and is deliberately not matched.
    # Guards, confidence and known_test_values are ClassiFinder's own.
    # Source: https://github.com/Helicone/helicone/blob/main/worker/src/lib/util/apiKeyRegex.ts
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>[sp]k-helicone(?:-eu)?(?:-cp)?(?:-rl)?"
        r"-[a-z0-9]{7}-[a-z0-9]{7}-[a-z0-9]{7}-[a-z0-9]{7})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # masks are pinned below rather than gated on entropy
    context_keywords=[
        "helicone",
        "HELICONE_API_KEY",
        "Helicone-Auth",
        "api_key",
        "gateway",
    ],
    known_test_values={
        # Single-character masks as rendered in docs and tutorials.
        "sk-helicone-" + "-".join(["x" * 7] * 4),
        "pk-helicone-" + "-".join(["x" * 7] * 4),
        "sk-helicone-" + "-".join(["0" * 7] * 4),
        "pk-helicone-" + "-".join(["0" * 7] * 4),
    },
    recommendation=(
        "Delete this key in the Helicone dashboard under Settings > API Keys"
        " and issue a replacement. Then review the organization's request logs"
        " for the exposure window: a secret key can read logged prompts and"
        " completions, and any key can write requests and costs into your"
        " account. Also rotate any provider keys stored in Helicone's vault."
    ),
    tags=["ai", "helicone", "observability", "gateway"],
)

# ===================================================
# HACK CLUB AI API KEY (2026-10-05)
# ===================================================
# Hack Club AI (ai.hackclub.com) is an OpenAI-compatible LLM proxy. In the
# vendor's own server source (hackclub/ai src/routes/api.tsx — read for the
# format facts only; no code copied), a key is minted as
#   `sk-hc-v1-${crypto.randomUUID()}${crypto.randomUUID()}` with '-' removed,
# i.e. 'sk-hc-v1-' + two lowercase-hex UUIDv4s = exactly 64 lowercase hex.
# (The UUIDv4 version/variant nibbles are NOT enforced, so a future switch to
# plain random hex is still caught.)
#
# DISJOINT FROM OPENAI: openai_api_key needs 'sk-' followed by 32+
# alphanumerics, which stops at the '-' after 'hc', so 'sk-hc-v1-...' never
# satisfies it. BOTH GUARDS REFUSE [A-Za-z0-9_-], so a 65-hex run matches
# nothing.
#
# Severity high: the key spends the owner's quota on the proxy's models.

HACKCLUB_AI_API_KEY = SecretPattern(
    id="hackclub_ai_api_key",
    name="Hack Club AI API Key",
    description=(
        "Hack Club AI API key — the literal 'sk-hc-v1-' prefix followed by"
        " exactly 64 lowercase hex characters (two dash-stripped UUIDv4s). Used"
        " as an OpenAI-compatible Bearer key against ai.hackclub.com; whoever"
        " holds it spends the owner's model quota."
    ),
    provider="hackclub",
    severity="high",
    # Format per the vendor's own server source (hackclub/ai, api.tsx: the
    # 'sk-hc-v1-' prefix plus two crypto.randomUUID() with dashes removed),
    # read for format facts only. Guards, confidence and test values are ours.
    # Source: https://github.com/hackclub/ai/blob/main/src/routes/api.tsx
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>sk-hc-v1-[0-9a-f]{64})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # hex body is ~4.0 bits/char — the 9-char prefix carries the precision
    context_keywords=["hackclub", "ai.hackclub.com", "HACKCLUB_AI_API_KEY", "Bearer"],
    known_test_values={
        # Hex masks. confidence_base 0.95 sits above the 0.85 FP-wordlist gate,
        # so they are pinned here and land at ~0.15.
        "sk-" + "hc-v1-" + fill * 64
        for fill in ("0", "a", "f")
    },
    recommendation=(
        "Revoke this key on the Hack Club AI dashboard (ai.hackclub.com, API"
        " keys) and create a replacement, then update every client and CI"
        " secret that uses it. Review the key's usage for requests you did not"
        " make during the exposure window."
    ),
    tags=["ai", "hackclub", "llm"],
)


# ===================================================
# MINIMAX API KEY — 'sk-api-' pay-as-you-go key (2026-10-09)
# ===================================================

# MiniMax (MiniMax-M2 / abab / speech / video models, platform.minimax.io)
# authenticates its OpenAI- and Anthropic-compatible APIs with a Bearer API
# key. Pay-as-you-go keys start with 'sk-api-'; Token Plan (subscription)
# keys start with 'sk-cp-' and are NOT matched here (their width has not been
# measured yet).
#
# THE WIDTH IS NOT VENDOR-DOCUMENTED. MiniMax's own docs show the 'sk-cp-'
# Token Plan prefix only; the 'sk-api-' pay-as-you-go prefix is stated by
# secondary integrator docs. Exactly 119 [A-Za-z0-9_-] after the prefix is
# taken from the Betterleaks (MIT) rule 'minimax-api-key', corroborated by a
# narrow measurement of public values (the measured sources are deliberately
# not named because they hold live keys).
#
# Disjoint from openai_api_key: 'sk-(?:proj-)?[a-zA-Z0-9]{32,}' cannot cross
# the hyphen after 'sk-api'. Guards refuse [A-Za-z0-9_-] on both sides, so a
# 120th character matches nothing rather than being truncated. confidence
# 0.90 (not the 0.95 long-prefix tier: the width is third-party, the prefix
# short) with no entropy gate — still above the 0.85 FP-wordlist gate, so a
# random body that happens to contain 'test' / 'demo' is not sunk.

MINIMAX_API_KEY = SecretPattern(
    id="minimax_api_key",
    name="MiniMax API Key",
    description=(
        "MiniMax pay-as-you-go API key — 'sk-api-' followed by 119 base64url"
        " characters. Grants access to MiniMax's text, speech, image and video"
        " model APIs, billed to the account."
    ),
    provider="minimax",
    severity="high",
    # MiniMax's docs show the 'sk-cp-' Token Plan sibling; 'sk-api-' (pay-as-
    # you-go) per integrator docs; width 119 per the Betterleaks (MIT) rule
    # minimax-api-key. Guards, confidence and test values are ClassiFinder's.
    # Source: https://platform.minimax.io/docs/token-plan/other-tools
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>sk-api-[A-Za-z0-9_-]{119})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,  # 119-char random body — the prefix + fixed width carry the precision
    context_keywords=[
        "minimax",
        "MINIMAX_API_KEY",
        "api.minimax.io",
        "api.minimaxi.com",
        "minimax.chat",
    ],
    known_test_values={
        # Single-character masks — how docs and redacted configs render this
        # key. 0.90 sits above the 0.85 FP-wordlist gate, so they are pinned
        # here (~0.15). Built by concatenation: no contiguous key literal.
        "sk-" + "api-" + fill * 119
        for fill in ("x", "X", "0", "a")
    },
    recommendation=(
        "Delete this key in the MiniMax console (platform.minimax.io, Account >"
        " API Keys) and create a replacement, then update every client and CI"
        " secret that uses it. Review usage and billing for requests you did not"
        " make during the exposure window. Store the key in a secrets manager and"
        " never ship it to a browser or mobile client."
    ),
    tags=["ai", "minimax", "llm"],
)



# ===================================================
# TOGETHER AI API KEY — 'tgp_v1_' (2026-10-10)
# ===================================================
# Together AI (together.ai — hosted open-model inference, fine-tuning and GPU
# clusters behind an OpenAI-compatible API at api.together.xyz) API key: the
# literal 'tgp_v1_' prefix followed by exactly 43 base64url characters
# ([A-Za-z0-9_-]), 50 in total. 43 is unpadded base64url of 32 bytes.
#
# HIGH VERIFICATION BURDEN: an earlier Together pattern was removed as
# non-existent because its format was guessed. This one is not:
# - PREFIX, VENDOR-ATTESTED: Together's own Apache-2.0 SDK
#   (togethercomputer/together-py, src/together/lib/cli/_track_cli.py)
#   redacts r"tgp_[a-z0-9_-]+" from CLI telemetry, and its unit test
#   (tests/unit/test_cli_telemetry.py) asserts a 'tgp_v1_...' literal is
#   redacted. Read for the format fact only; no code copied.
# - WIDTH AND ALPHABET, THIRD-PARTY: the Betterleaks (MIT) rule
#   togetherai-api-key is tgp_v1_[A-Za-z0-9_-]{43}; its own false-positive
#   fixtures reject a 36-character body and a 'tgp_v2_' prefix. Together's
#   public docs still show only a placeholder, so the 43 is not a vendor
#   statement.
#
# 'tgp_v1_' is a 7-character literal with a version segment, so the pattern
# is structurally anchored: confidence 0.90 with no entropy gate (below the
# 0.95 long-prefix tier because the width is third-party; above the 0.85
# FP-wordlist gate). Guards refuse [A-Za-z0-9_-] on both sides: a 44th
# character matches nothing rather than being truncated.
#
# Severity high: the key spends the owner's billed inference, fine-tuning
# and dedicated-endpoint quota.

TOGETHER_API_KEY = SecretPattern(
    id="together_api_key",
    name="Together AI API Key",
    description=(
        "Together AI API key — the literal 'tgp_v1_' prefix followed by exactly"
        " 43 base64url characters. Sent as a Bearer key to api.together.xyz;"
        " whoever holds it spends the owner's inference and fine-tuning quota."
    ),
    provider="together",
    severity="high",
    # Prefix per Together's own SDK (together-py _track_cli.py redacts
    # 'tgp_...'; its unit test uses a 'tgp_v1_' literal). The 43-character
    # base64url width is from the Betterleaks (MIT) rule togetherai-api-key.
    # Guards, confidence and known_test_values are ClassiFinder's own.
    # Source: https://github.com/betterleaks/betterleaks/blob/main/cmd/generate/config/rules/togetherai.go
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>tgp_v1_[A-Za-z0-9_-]{43})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,  # base64url body ~5.4 bits/char — the versioned prefix carries the precision
    context_keywords=[
        "together",
        "together.ai",
        "together.xyz",
        "TOGETHER_API_KEY",
        "Together(",
        "Bearer",
    ],
    known_test_values={
        # Single-character masks — how docs and redacted configs render this
        # key. 0.90 sits above the 0.85 FP-wordlist gate, so they are pinned
        # (~0.15). Built by concatenation so no contiguous key-shaped literal
        # sits in source.
        "tg" + "p_v1_" + fill * 43
        for fill in ("x", "X", "0", "a")
    },
    recommendation=(
        "Revoke this key in the Together AI dashboard (Settings > API Keys)"
        " and create a replacement, then update every client, notebook and CI"
        " secret that sends it as TOGETHER_API_KEY. Review usage and billing"
        " for inference, fine-tuning jobs and dedicated endpoints you did not"
        " start during the exposure window."
    ),
    tags=["ai", "together", "llm", "inference"],
)


# ===================================================
# NVIDIA API KEY — 'nvapi-' (2026-10-16)
# ===================================================
# NVIDIA API key (build.nvidia.com / NGC / NIM): the literal 'nvapi-' prefix
# followed by exactly 64 base64url characters. Sent as a Bearer key to
# integrate.api.nvidia.com and other NVIDIA-hosted endpoints.
# - PREFIX, VENDOR-DOCUMENTED: NVIDIA's own NeMo Retriever docs state that
#   keys typically start with 'nvapi-' and show NVIDIA_API_KEY="nvapi-...";
#   keys are generated at build.nvidia.com.
# - WIDTH + ALPHABET, MEASURED: the vendor publishes only truncated
#   placeholders. Every public value in a narrow single-prefix measurement
#   (3 samples) was 64 characters of [A-Za-z0-9_-]; the measured sources are
#   not named because they hold live keys. Thin evidence: re-measure the
#   width if more samples turn up.
#
# The body may START with '-' or '_', so there is no \b after the prefix; the
# lookbehind/lookahead guards refuse [A-Za-z0-9_-] on both sides, so a 65th
# character matches nothing rather than being truncated. Confidence 0.90 with
# no entropy gate (6-character vendor prefix; width is measured, not vendor
# stated; above the 0.85 FP-wordlist gate). Severity high: the key spends the
# owner's NVIDIA-hosted inference quota.

NVIDIA_API_KEY = SecretPattern(
    id="nvidia_api_key",
    name="NVIDIA API Key",
    description=(
        "NVIDIA API key — the literal 'nvapi-' prefix followed by exactly 64"
        " base64url characters. Authenticates to NVIDIA-hosted NIM / build.nvidia.com"
        " endpoints; whoever holds it spends the owner's inference quota."
    ),
    provider="nvidia",
    severity="high",
    # Source: https://docs.nvidia.com/nemo/retriever/26.5.0/extraction/api-keys/
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>nvapi-[A-Za-z0-9_-]{64})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,  # base64url body ~5.4 bits/char — the vendor prefix carries the precision
    context_keywords=[
        "nvidia",
        "NVIDIA_API_KEY",
        "NGC_API_KEY",
        "build.nvidia.com",
        "integrate.api.nvidia.com",
    ],
    known_test_values={
        # Single-character masks — how docs and redacted configs render this
        # key. 0.90 sits above the 0.85 FP-wordlist gate, so they are pinned
        # (~0.15). Built by concatenation: no contiguous key literal sits in
        # source (GitHub push protection).
        "nv" + "api-" + fill * 64
        for fill in ("x", "X", "0", "a")
    },
    recommendation=(
        "Revoke this key at build.nvidia.com (profile > API Keys), generate a"
        " replacement, and update every deployment that uses it. Review recent"
        " usage for unexpected requests."
    ),
    tags=["ai", "nvidia", "llm"],
)

# ===================================================
# LLAMACLOUD / LLAMAPARSE API KEY — 'llx-' (2026-10-17)
# ===================================================
# LlamaCloud API key (LlamaParse, LlamaExtract, LlamaCloud indexes): the
# literal 'llx-' prefix followed by exactly 48 alphanumeric characters. Sent
# as a Bearer key to api.cloud.llamaindex.ai and read by the LlamaIndex SDKs
# from LLAMA_CLOUD_API_KEY.
# - PREFIX, VENDOR-DOCUMENTED: LlamaIndex's own LlamaParse API-key page and
#   SDK quickstart show LlamaCloud(api_key="llx-...") and
#   LLAMA_CLOUD_API_KEY="llx-...".
# - WIDTH + ALPHABET, MEASURED: the vendor publishes only truncated
#   placeholders. Every public value in a narrow single-prefix measurement
#   (10 samples) was 48 characters of [A-Za-z0-9]; the measured sources are
#   not named because they hold live keys.
#
# The lookbehind/lookahead guards refuse [A-Za-z0-9_-] on both sides, so a
# 49th character matches nothing rather than being truncated, and 'llx-' is
# never carved out of a longer identifier. Confidence 0.95 with no entropy
# gate (vendor prefix plus fixed-width body). Severity high: the key spends
# the owner's LlamaCloud parsing credits and reads every index and pipeline
# in the project.

LLAMACLOUD_API_KEY = SecretPattern(
    id="llamacloud_api_key",
    name="LlamaCloud / LlamaParse API Key",
    description=(
        "LlamaCloud API key (LlamaParse / LlamaExtract / LlamaIndex Cloud) — the"
        " literal 'llx-' prefix followed by exactly 48 alphanumeric characters."
        " Authenticates to api.cloud.llamaindex.ai; whoever holds it spends the"
        " owner's parsing credits and can read the project's indexes and pipelines."
    ),
    provider="llamacloud",
    severity="high",
    # Source: https://developers.llamaindex.ai/llamaparse/general/api_key
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>llx-[A-Za-z0-9]{48})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # base62 body ~5.3 bits/char — the vendor prefix carries the precision
    context_keywords=[
        "llamacloud",
        "llamaparse",
        "llamaindex",
        "LLAMA_CLOUD_API_KEY",
        "api.cloud.llamaindex.ai",
    ],
    known_test_values={
        # Single-character masks — how docs and redacted configs render this
        # key. 0.95 sits above the 0.85 FP-wordlist gate, so they are pinned
        # (~0.15). Built by concatenation: no contiguous key literal sits in
        # source (GitHub push protection).
        "ll" + "x-" + fill * 48
        for fill in ("x", "X", "0", "a")
    },
    recommendation=(
        "Revoke this key in LlamaCloud (cloud.llamaindex.ai > API Keys), generate a"
        " replacement, and update every deployment that uses it. Review recent"
        " LlamaParse / LlamaExtract usage for unexpected jobs."
    ),
    tags=["ai", "llamacloud", "llamaindex", "llm"],
)

# ===================================================
# CARTESIA API KEY — 'sk_car_' / 'sk_car_admin_' (2026-10-18)
# ===================================================
# Cartesia (Sonic text-to-speech / voice agents) API key: the literal
# 'sk_car_' prefix, optionally followed by 'admin_' for an organization
# admin key, then exactly 22 alphanumeric characters. Sent as X-API-Key or
# a Bearer token to api.cartesia.ai and read by the Cartesia SDKs from
# CARTESIA_API_KEY.
# - PREFIXES, VENDOR-DOCUMENTED: Cartesia's own API-keys reference documents
#   the admin key as 'sk_car_admin_...' (issued at play.cartesia.ai/keys/admin)
#   and states that key IDs never start with 'sk_'; every other endpoint's
#   Authorizations block reads "Cartesia API key (sk_car_...)".
# - WIDTH + ALPHABET, MEASURED: the vendor publishes only truncated
#   placeholders. Every public standard-key value in a narrow single-prefix
#   measurement (13 samples, plus one truncated) was 22 characters of
#   [A-Za-z0-9]; the measured sources are not named because they hold live
#   keys. The ADMIN body width is UNMEASURED and assumed equal: an admin key
#   of another width is missed (generic fallback at most), never mis-sliced,
#   because '_' is outside the body alphabet.
#
# The lookbehind/lookahead guards refuse [A-Za-z0-9_-] on both sides, so a
# 23rd character matches nothing rather than being truncated, and 'sk_car_'
# is never carved out of a longer snake_case identifier (sk_car_model_id).
# Confidence 0.95 with no entropy gate (vendor prefix plus fixed-width
# body). Severity high: a standard key spends the owner's TTS / voice
# credits; an admin key additionally manages every key in the organization.

CARTESIA_API_KEY = SecretPattern(
    id="cartesia_api_key",
    name="Cartesia API Key",
    description=(
        "Cartesia API key (Sonic text-to-speech / voice agents) — the literal"
        " 'sk_car_' prefix, optionally 'sk_car_admin_' for an organization admin"
        " key, followed by exactly 22 alphanumeric characters. Authenticates to"
        " api.cartesia.ai; whoever holds it spends the owner's TTS credits, and an"
        " admin key can create, list and revoke every API key in the organization."
    ),
    provider="cartesia",
    severity="high",
    # Source: https://docs.cartesia.ai/api-reference/api-keys/get
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>sk_car_(?:admin_)?[A-Za-z0-9]{22})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # base62 body ~4.4 bits/char at 22 wide — the vendor prefix carries the precision
    context_keywords=[
        "cartesia",
        "CARTESIA_API_KEY",
        "CARTESIA_ADMIN_API_KEY",
        "api.cartesia.ai",
        "sonic",
        "tts",
    ],
    known_test_values={
        # Single-character masks — how docs and redacted configs render this
        # key, for both prefixes. 0.95 sits above the 0.85 FP-wordlist gate,
        # so they are pinned (~0.15). Built by concatenation: no contiguous key
        # literal sits in source (GitHub push protection).
        "sk_" + "car_" + admin + fill * 22
        for admin in ("", "admin_")
        for fill in ("x", "X", "0", "a")
    },
    recommendation=(
        "Revoke this key in Cartesia (play.cartesia.ai > API Keys, or > Admin Keys"
        " for an sk_car_admin_ key), generate a replacement, and update every"
        " deployment that uses it. If it was an admin key, audit the organization's"
        " other API keys for ones you did not create."
    ),
    tags=["ai", "cartesia", "tts", "voice"],
)

# ===================================================
# BROWSERBASE API KEY — 'bb_live_' (2026-10-19)
# ===================================================
# Browserbase (headless cloud browsers for AI agents; Stagehand) API key:
# the literal 'bb_live_' prefix followed by exactly 27 base64url characters.
# Sent in the X-BB-API-Key header to api.browserbase.com and read by the
# Browserbase / Stagehand SDKs from BROWSERBASE_API_KEY.
# - PREFIX, VENDOR-DOCUMENTED: Browserbase's own docs (docs.browserbase.com
#   quickstarts) show BROWSERBASE_API_KEY="bb_live_..." and document the
#   X-BB-API-Key header.
# - WIDTH + ALPHABET, MEASURED: the vendor publishes only truncated
#   placeholders. Every public value in a narrow single-prefix measurement
#   (7 samples) was 27 characters of [A-Za-z0-9_-]; the measured sources are
#   not named because they hold live keys. No 'bb_test_' sibling is
#   corroborated, so none is matched.
#
# The lookbehind/lookahead guards refuse [A-Za-z0-9_-] on both sides, so a
# 28th character matches nothing rather than being truncated. Because '_' is
# in the body alphabet, a snake_case identifier of exactly the right width
# (bb_live_session_identifier_...) could fit the shape; the 3.9-bit entropy
# gate sinks those (English identifiers score ~3.5-3.9 over the whole
# value, random bodies >= ~4.0). Confidence 0.90 (vendor prefix, measured
# width; above the 0.85 FP-wordlist gate). Severity high: whoever holds it
# runs cloud browser sessions billed to the owner and can read their
# session recordings, logs and contexts.

BROWSERBASE_API_KEY = SecretPattern(
    id="browserbase_api_key",
    name="Browserbase API Key",
    description=(
        "Browserbase API key (headless cloud browsers for AI agents, Stagehand) —"
        " the literal 'bb_live_' prefix followed by exactly 27 base64url"
        " characters. Authenticates to api.browserbase.com via the X-BB-API-Key"
        " header; whoever holds it runs browser sessions billed to the owner and"
        " can read the project's session recordings, logs and stored contexts."
    ),
    provider="browserbase",
    severity="high",
    # Source: https://docs.browserbase.com/integrations/vercel/agent-browser/quickstart
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>bb_live_[A-Za-z0-9_-]{27})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=3.9,  # random 27-char base64url bodies score >= ~4.0; snake_case identifiers <= ~3.9
    context_keywords=[
        "browserbase",
        "BROWSERBASE_API_KEY",
        "BROWSERBASE_PROJECT_ID",
        "X-BB-API-Key",
        "api.browserbase.com",
        "stagehand",
    ],
    known_test_values={
        # Single-character masks — how docs and redacted configs render this
        # key. Pinned (~0.15). Built by concatenation: no contiguous key
        # literal sits in source (GitHub push protection).
        "bb_" + "live_" + fill * 27
        for fill in ("x", "X", "0", "a")
    },
    recommendation=(
        "Rotate this key in the Browserbase dashboard (Settings > API Keys),"
        " update every deployment that reads BROWSERBASE_API_KEY, and review the"
        " project's recent sessions for ones you did not start."
    ),
    tags=["ai", "browserbase", "browser", "agents"],
)

# ===================================================
# TAVILY API KEY — 'tvly-' / 'tvly-dev-' (2026-10-19)
# ===================================================
# Tavily (search / extract API for LLM agents) API key: the literal 'tvly-'
# prefix, optionally followed by 'dev-' for a development key, then exactly
# 32 alphanumeric characters. Sent as 'Authorization: Bearer tvly-...' to
# api.tavily.com and read by the Tavily SDKs and LangChain integration from
# TAVILY_API_KEY.
# - PREFIXES, VENDOR-DOCUMENTED: Tavily's own docs authenticate with
#   'Bearer tvly-YOUR_API_KEY', and its enterprise key-generation reference
#   returns development keys as 'tvly-dev-...' (key_type 'development' is
#   the default; the production key prefix is not shown and is not guessed
#   here beyond the bare 'tvly-').
# - WIDTH + ALPHABET, MEASURED: the vendor publishes only truncated values.
#   Every public value in a narrow single-prefix measurement was 32
#   [A-Za-z0-9] after the prefix; the measured sources are not named
#   because they hold live keys.
#
# Both guards refuse [A-Za-z0-9_-], so a 33rd character matches nothing
# rather than being truncated, and because '-' is outside the body alphabet
# a 'tvly-<other>-' key with an unknown infix is missed, never mis-sliced.
# Confidence 0.95, no entropy gate. Severity high: whoever holds the key
# spends the owner's search credits.

TAVILY_API_KEY = SecretPattern(
    id="tavily_api_key",
    name="Tavily API Key",
    description=(
        "Tavily API key (search / extract API for LLM agents) — the literal"
        " 'tvly-' prefix, optionally 'tvly-dev-' for a development key,"
        " followed by exactly 32 alphanumeric characters. Authenticates to"
        " api.tavily.com and spends the owner's search credits."
    ),
    provider="tavily",
    severity="high",
    # Source: https://docs.tavily.com/documentation/enterprise/generate-keys
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>tvly-(?:dev-)?[A-Za-z0-9]{32})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # vendor prefix plus fixed-width body carries the precision
    context_keywords=[
        "tavily",
        "TAVILY_API_KEY",
        "api.tavily.com",
        "TavilyClient",
        "search",
    ],
    known_test_values={
        # Single-character masks, both prefixes. Built by concatenation.
        "tv" + "ly-" + dev + fill * 32
        for dev in ("", "dev-")
        for fill in ("x", "X", "0", "a")
    },
    recommendation=(
        "Delete this key in the Tavily dashboard (app.tavily.com > API Keys),"
        " create a replacement and update TAVILY_API_KEY wherever it is set"
        " (agent configs, CI secrets, notebooks). Check the account's usage"
        " for searches you did not make."
    ),
    tags=["ai", "tavily", "search", "llm"],
)


# ===================================================
# DEEPL (machine translation API)
# ===================================================

DEEPL_API_FREE_KEY = SecretPattern(
    id="deepl_api_free_key",
    name="DeepL API Free Authentication Key",
    description=(
        "DeepL API Free authentication key — a lowercase dashed GUID"
        " (8-4-4-4-12 hex) followed by the literal ':fx' suffix that DeepL"
        " uses to mark Free-plan keys. Sent as 'Authorization: DeepL-Auth-Key"
        " <key>' and bills translation usage to the owner's account."
    ),
    provider="deepl",
    severity="high",
    # The ':fx' suffix is the whole anchor: a bare GUID is unshippable, and
    # DeepL API Pro keys (the same GUID without ':fx') are deliberately not
    # matched for that reason.
    # Format per https://developers.deepl.com/docs/getting-started/auth
    regex=re.compile(
        r"(?<![0-9A-Za-z-])"
        r"(?P<secret>[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
        r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}:fx)"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.92,
    entropy_threshold=0.0,  # fixed GUID + ':fx' layout; hex cannot hold an FP-wordlist term
    context_keywords=["deepl", "DEEPL_AUTH_KEY", "DEEPL_API_KEY", "DeepL-Auth-Key", "auth_key"],
    known_test_values={
        # DeepL's own documentation example, and an all-zero mask. Built by
        # concatenation so no contiguous key literal is committed.
        "279a2e9d-83b3-c416-" + "7e2d-f721593e42a0" + ":fx",
        "00000000-0000-0000-" + "0000-000000000000" + ":fx",
    },
    recommendation=(
        "Delete this key under Account > API Keys in your DeepL account and"
        " create a replacement, then update DEEPL_AUTH_KEY wherever it is"
        " configured. Check the account's usage page for character counts you"
        " do not recognise."
    ),
    tags=["ai", "deepl", "translation"],
)


# ===================================================
# CEREBRAS
# ===================================================
# Cerebras Inference API key: the literal 'csk-' prefix followed by exactly 48
# mixed-case alphanumerics. Sent as 'Authorization: Bearer csk-...' to
# api.cerebras.ai and read by the vendor SDKs from CEREBRAS_API_KEY.
# - PREFIX, VENDOR SOURCE: the vendor's own integration guide tells users to
#   "verify your API key is correct and starts with csk-".
# - WIDTH AND CHARSET ARE MEASURED, NOT VENDOR-DOCUMENTED: Cerebras does not
#   publish the body length. A narrow 2026-11-02 measurement of public .env
#   files found seven distinct real values, every one exactly 48 mixed-case
#   alphanumerics and nothing else (the measured sources are deliberately not
#   named because they hold live keys). The mixed-case alphabet is the
#   measured one; a lowercase-only reading seen in some third-party catalogs
#   is wrong.
# - COLLISION, FIXED HERE: the legacy branch of openai_api_key
#   ('sk-(?:proj-)?[a-zA-Z0-9]{32,}') had no left boundary, so 'csk-<48>' used
#   to be reported as the OpenAI key 'sk-<48>'. openai_api_key now carries a
#   (?<![A-Za-z0-9]) left guard, which is the only change made to it.
#
# Guards refuse [A-Za-z0-9] on both sides, so a 49th body character matches
# nothing rather than being truncated. Confidence 0.90 (not the 0.95
# vendor-width tier: the width is measured, the prefix short) with no entropy
# gate — still above the 0.85 FP-wordlist gate, so a random body that happens
# to contain 'test' / 'demo' is not sunk. Severity high: the key bills
# inference to the account and reads every model the account can reach.

CEREBRAS_API_KEY = SecretPattern(
    id="cerebras_api_key",
    name="Cerebras Inference API Key",
    description=(
        "Cerebras Inference API key — the literal 'csk-' prefix followed by"
        " exactly 48 mixed-case alphanumerics. Presented as a Bearer token to"
        " api.cerebras.ai; grants billable access to every model the account"
        " can reach."
    ),
    provider="cerebras",
    severity="high",
    # Prefix per the vendor's own integration guide ("starts with csk-"); the
    # 48-character mixed-case body is measured on public values. Guards,
    # confidence and known_test_values are ClassiFinder's own. Independently
    # authored; no third-party detector consulted.
    # Source: https://inference-docs.cerebras.ai/integrations/dify
    regex=re.compile(
        r"(?<![A-Za-z0-9])"
        r"(?P<secret>csk-[A-Za-z0-9]{48})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.90,
    entropy_threshold=0.0,  # literal prefix plus exact width carries the precision
    context_keywords=[
        "cerebras",
        "CEREBRAS_API_KEY",
        "api.cerebras.ai",
        "csk",
        "Authorization",
        "Bearer",
    ],
    known_test_values={
        # Single-character masks. Built by concatenation so no scannable key
        # literal exists in source.
        "cs" + "k-" + fill * 48
        for fill in ("x", "X", "0", "a")
    },
    recommendation=(
        "Revoke this key in the Cerebras Cloud console under API Keys and"
        " issue a replacement. Review the account's usage dashboard for"
        " inference you did not run while the key was exposed."
    ),
    tags=["ai", "cerebras", "llm", "inference"],
)


# ===================================================
# DIFY
# ===================================================
# Dify (open-source LLM app platform) API keys: a kind prefix + exactly 24
# alphanumerics. The vendor's own generator is ApiToken.generate_api_key(prefix,
# n) = prefix + generate_string(n), where generate_string draws from
# string.ascii_letters + string.digits with a CSPRNG (api/libs/helper.py), and
# every caller passes n=24 (api/repositories/app/api_key_repository.py and
# api/repositories/knowledge/dataset_api_key_repository.py). The prefixes name
# the kind:
#   app-      app API key (api/services/app/api_key_service.py) — calls the
#             app's chat / completion / workflow endpoints as the app
#   dataset-  knowledge-base API key (api/services/knowledge/api_key_service.py)
#   ds-       per-dataset API key (same service)
# Sent as 'Authorization: Bearer app-...' to api.dify.ai or a self-hosted
# /v1/... endpoint and read from DIFY_API_KEY by the SDKs and integrations.
#
# CONTEXT-GATED ON PURPOSE (tuning-guide Fix 5): 'app-' and 'ds-' are generic
# English prefixes, so a bare 'app-<24 alnum>' is not a credential claim on its
# own. confidence_base 0.48 sits below the default min_confidence of 0.50; the
# finding surfaces only when at least one context keyword (+0.02 each) is
# within 50 characters — a DIFY_* variable, the vendor host, a Dify endpoint
# path, or the Bearer carrier the key is always presented in. entropy_threshold
# 3.0 sinks single-character masks (-0.50). The 24-wide mixed-case run with
# guards on both sides is the structural anchor; a 23rd or 25th character
# matches nothing rather than being truncated. Severity high: an app key is
# the app's full API, a dataset key reads and writes the knowledge base.

DIFY_API_KEY = SecretPattern(
    id="dify_api_key",
    name="Dify App / Dataset API Key",
    description=(
        "Dify API key — the 'app-' (app API key), 'dataset-' (knowledge-base"
        " API key) or 'ds-' (dataset API key) prefix followed by exactly 24"
        " alphanumerics, per the vendor's own generator. Presented as a Bearer"
        " token to api.dify.ai or a self-hosted Dify; grants the app's API or"
        " read/write access to its knowledge base. Context-gated: surfaces at"
        " the default threshold only beside a Dify keyword or a Bearer carrier."
    ),
    provider="dify",
    severity="high",
    # Prefixes per api/services/app/api_key_service.py ('app-') and
    # api/services/knowledge/api_key_service.py ('dataset-', 'ds-'); width 24
    # per the repository callers; charset per libs/helper.py generate_string.
    # Independently authored from the vendor's own Apache-2.0 repository.
    # Source: https://github.com/langgenius/dify/blob/main/api/models/model.py
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>(?:app|dataset|ds)-[A-Za-z0-9]{24})"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    # Below the 0.50 default threshold by design — one context keyword lifts it
    # over (0.48 + 0.02). Depends on _context_boost adding +0.02 per keyword.
    confidence_base=0.48,
    entropy_threshold=3.0,  # 24 random mixed-case chars sit near 4.3 bits; masks near 0
    context_keywords=[
        "dify",
        "DIFY_API_KEY",
        "DIFY_API_BASE",
        "api.dify.ai",
        "chat-messages",
        "completion-messages",
        "workflows/run",
        "datasets",
        "Bearer",
    ],
    known_test_values={
        # Single-character masks for all three kinds. Built by concatenation so
        # no scannable key literal exists in source.
        kind + "-" + fill * 24
        for kind in ("app", "dataset", "ds")
        for fill in ("x", "X", "0")
    },
    recommendation=(
        "Delete this key in the Dify console (the app's API Access page for an"
        " 'app-' key, the knowledge base's API page for 'dataset-' / 'ds-') and"
        " create a replacement. Review the app's logs and the knowledge base's"
        " documents for calls or edits you did not make while it was exposed."
    ),
    tags=["ai", "dify", "llm", "agent-platform"],
)


# ===================================================
# E2B
# ===================================================
# E2B (cloud sandboxes for AI agents) team API key: the literal 'e2b_' prefix
# followed by lowercase hex. Read from E2B_API_KEY by the SDKs and CLI and
# sent as the X-API-Key header to api.e2b.app; it creates, connects to and
# kills every sandbox the team owns.
# - PREFIX, VENDOR SOURCE: packages/shared/pkg/keys/constants.go
#   `const ApiKeyPrefix = "e2b_"`.
# - WIDTH, VENDOR SOURCE: packages/shared/pkg/keys/key.go `keyLength = 20`,
#   GenerateKey() = prefix + hex.EncodeToString(20 random bytes) → 40 hex.
# - SECOND WIDTH, VENDOR SOURCE: the vendor's own install tests and seed
#   fixtures pin a 32-hex team-key shape ('e2b_<32 hex> is the team-key
#   shape', embed/tests/team-api-key.bats; packages/local-dev/
#   seed-local-database_test.go). Both widths are matched exactly — 32 or 40,
#   nothing in between and nothing longer.
# - The vendor repository was renamed from e2b-dev/infra to e2b-dev/runtime;
#   the old URL redirects to the same files.
#
# entropy_threshold 0.0 ON PURPOSE: a hex body scores ~3.7-4.0 bits and the
# generic patterns already sink it to 0.19; the literal prefix + exact width
# is the anchor, so no entropy gate is applied. Guards refuse [A-Za-z0-9] on
# both sides, so a 33rd..39th or 41st hex character matches nothing rather
# than being truncated. Confidence 0.95 (vendor generator width), severity
# high: the key is the whole team's sandbox fleet.

E2B_API_KEY = SecretPattern(
    id="e2b_api_key",
    name="E2B Sandbox API Key",
    description=(
        "E2B team API key — the literal 'e2b_' prefix followed by exactly 40"
        " lowercase hex characters (the generator's 20 random bytes) or the"
        " 32-hex shape the vendor's own seed fixtures pin. Read from E2B_API_KEY"
        " and sent as X-API-Key; creates, connects to and kills every sandbox"
        " the team owns."
    ),
    provider="e2b",
    severity="high",
    # Prefix per keys/constants.go, 40-hex width per keys/key.go GenerateKey(),
    # 32-hex shape per the vendor's own team-api-key.bats and seed test, all in
    # E2B's own Apache-2.0 repository. Independently authored.
    # Source: https://github.com/e2b-dev/runtime/blob/main/packages/shared/pkg/keys/key.go
    regex=re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>e2b_[0-9a-f]{32}(?:[0-9a-f]{8})?)"
        r"(?![A-Za-z0-9])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # hex body must not inherit the generic entropy penalty
    context_keywords=[
        "e2b",
        "E2B_API_KEY",
        "e2b.dev",
        "e2b.app",
        "sandbox",
        "X-API-Key",
    ],
    known_test_values={
        # The vendor's own seed / install-test fixtures (sequential byte runs).
        # Built by concatenation so no scannable key literal exists in source.
        "e2" + "b_" + "ffeeddccbbaa99887766554433221100",
        "e2" + "b_" + "0f0e0d0c0b0a09080706050403020100",
        "e2" + "b_" + "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
    }
    | {
        # Single-character masks at both widths.
        "e2" + "b_" + fill * width
        for fill in ("0", "a", "f")
        for width in (32, 40)
    },
    recommendation=(
        "Delete this key in the E2B dashboard under Team > API Keys and create a"
        " replacement, then update every agent, CI job and SDK config that reads"
        " E2B_API_KEY. Review the team's sandbox list and usage for sandboxes"
        " you did not start while the key was exposed."
    ),
    tags=["ai", "e2b", "sandbox", "agent-infra"],
)


# ===================================================
# FIREWORKS AI API KEY — 'fw_' (2026-11-02)
# ===================================================
# Fireworks AI (hosted open-model inference: Llama, DeepSeek, Qwen, Mixtral
# serverless + dedicated deployments, fine-tuning) API key: the literal
# 'fw_' prefix followed by exactly 22 or 24 alphanumeric characters. Sent as
# 'Authorization: Bearer fw_...' to api.fireworks.ai and read by the
# Fireworks SDKs, firectl and the OpenAI-compatible client from
# FIREWORKS_API_KEY.
# - PREFIX, VENDOR-CONFIRMED: Fireworks' own CLI source (fw-ai/nexus-cli,
#   packages/setup-cli/lib/keys/key-type.mjs) tests
#   key.startsWith("fw_") as isFireworksKey, and its validateFireworksKey
#   rejects anything else (error text "expected fw_…"); the vendor test suite
#   now explicitly REJECTS the older 'fpk_' spelling, so only 'fw_' is
#   matched. The vendor validator is prefix-only.
# - WIDTH + ALPHABET, MEASURED: docs.fireworks.ai uses the placeholder
#   your_api_key_here. Every public value in a narrow single-prefix
#   measurement (12 samples) was 24 (8x) or 22 (4x) characters of
#   [A-Za-z0-9] — two generations, no third width; the measured sources are
#   not named because they hold live keys.
#
# 'fw_' is short and semi-generic (firmware / framework identifiers), so
# precision comes from four things rather than the prefix alone: the body
# alphabet excludes '_' and '-', so a snake_case identifier (fw_update_
# firmware_image) can never fit the shape; both guards refuse [A-Za-z0-9_-],
# so 'fw_' is never carved out of a longer identifier and a 23rd / 25th
# character matches nothing rather than being truncated; a 3.5-bit entropy
# gate sinks masks, digit runs and repeated-pair bodies (random base62
# bodies score >= ~3.5 at 22 wide, >= ~3.8 at 24 — p0.1 = 3.78 / 3.91 —
# so the gate costs no measurable recall); and confidence_base 0.85
# (vendor prefix, measured width, semi-generic prefix) sits AT the 0.85
# FP-wordlist gate, so a real key whose body happens to spell 'test' is
# not penalised, while the fireworks context keywords lift real carriers
# above it. Severity high: whoever holds the key spends the owner's
# inference credits and can reach their deployments and fine-tuned models.

FIREWORKS_API_KEY = SecretPattern(
    id="fireworks_api_key",
    name="Fireworks AI API Key",
    description=(
        "Fireworks AI API key (hosted open-model inference, fine-tuning and"
        " dedicated deployments) — the literal 'fw_' prefix followed by exactly"
        " 22 or 24 alphanumeric characters. Sent as 'Authorization: Bearer"
        " fw_...' to api.fireworks.ai; whoever holds it spends the owner's"
        " inference credits and can reach their deployments and fine-tuned"
        " models."
    ),
    provider="fireworks",
    severity="high",
    # Source: https://github.com/fw-ai/nexus-cli/blob/main/packages/setup-cli/lib/keys/key-type.mjs
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>fw_[A-Za-z0-9]{22}(?:[A-Za-z0-9]{2})?)"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.85,
    entropy_threshold=3.5,  # random 22/24-char base62 bodies score >= ~3.5; masks, digit runs and repeated pairs fall below
    context_keywords=[
        "fireworks",
        "FIREWORKS_API_KEY",
        "FIREWORKS_KEY",
        "api.fireworks.ai",
        "fireworks.ai",
        "firectl",
        "inference",
    ],
    known_test_values={
        # Single-character masks at both widths — how docs and redacted
        # configs render this key — plus sequential-digit masks, which clear
        # the entropy gate. Pinned (~0.15). Built by concatenation: no
        # contiguous key literal sits in source (GitHub push protection).
        *("fw" + "_" + fill * width for width in (22, 24) for fill in ("x", "X", "0", "a")),
        *(
            "fw" + "_" + (run * 3)[:width]
            for width in (22, 24)
            for run in ("0123456789", "1234567890")
        ),
    },
    recommendation=(
        "Delete this key in the Fireworks AI dashboard (fireworks.ai > Account"
        " > API Keys), create a replacement and update FIREWORKS_API_KEY wherever"
        " it is set (agent configs, CI secrets, notebooks, firectl). Check the"
        " account's usage for inference calls you did not make."
    ),
    tags=["ai", "fireworks", "llm", "inference"],
)


# ===================================================
# VECTARA API KEY — 'zut_' / 'zqt_' / 'zwt_' (2026-11-09)
# ===================================================
# Vectara (RAG / semantic search platform) API key, sent as the x-api-key
# header to api.vectara.io. Vectara's own docs: "For ease of
# identification, the API Key types each have a specific prefix: Personal
# API Keys begin with zut_ / Query API Keys begin with zqt_ / Index API Keys
# begin with zwt_". Personal keys act as the user across the account; query
# keys read corpora; index keys read and write them.
# - PREFIXES, VENDOR-STATED (console-ui/api-access-overview).
# - WIDTH + ALPHABET, MEASURED: every public zut_ / zqt_ sample was exactly
#   38 base64url characters after the prefix (42 in all); the vendor states
#   zwt_ uses the same scheme (its short doc example is illustrative only).
#
# A four-character prefix, so precision comes from the shape: an exact
# 38-wide base64url body, word/'-' guards on both sides, and lookaheads
# requiring at least one digit and one upper-case letter in the body
# (random base64url bodies lack either with probability < 0.2%), which keeps
# snake_case identifiers such as 'zut_some_long_identifier_...' out. A
# 3.5-bit entropy gate sinks masks; confidence_base 0.88 stays above the
# 0.85 FP-wordlist gate. One pattern covers all three key types; severity
# high (the personal key is full-account).

VECTARA_API_KEY = SecretPattern(
    id="vectara_api_key",
    name="Vectara API Key",
    description=(
        "Vectara API key — 'zut_' (personal), 'zqt_' (query) or 'zwt_' (index)"
        " followed by 38 base64url characters (42 in all). Sent as x-api-key to"
        " api.vectara.io; a personal key acts as the user across the account,"
        " query / index keys read or write the corpora they are scoped to."
    ),
    provider="vectara",
    severity="high",
    # Source: https://docs.vectara.com/docs/console-ui/api-access-overview
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>z(?:ut|qt|wt)_"
        r"(?=[A-Za-z0-9_-]{0,37}[0-9])(?=[A-Za-z0-9_-]{0,37}[A-Z])"
        r"[A-Za-z0-9_-]{38})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.88,
    entropy_threshold=3.5,  # random base64url bodies score >= ~4.3 bits; masks fall below
    context_keywords=[
        "vectara",
        "VECTARA_API_KEY",
        "x-api-key",
        "api.vectara.io",
        "corpus_key",
        "customer_id",
    ],
    known_test_values={
        # Single-character masks (with the digit / upper-case each body needs).
        *(p + "_" + "X" * 37 + "0" for p in ("zut", "zqt", "zwt")),
        *(p + "_" + "A0" * 19 for p in ("zut", "zqt", "zwt")),
    },
    recommendation=(
        "Delete the key in the Vectara console (API Keys, or Personal API Key"
        " for zut_), create a replacement with the narrowest role and corpus"
        " scope, and update every application that used it. Query keys"
        " embedded in a front end should be rate-limited and read-only."
    ),
    tags=["ai", "vectara", "rag", "search"],
)


ONYX_PERSONAL_ACCESS_TOKEN = SecretPattern(
    id="onyx_personal_access_token",
    name="Onyx Personal Access Token",
    description=(
        "Onyx (open-source enterprise search / AI assistant) personal access"
        " token — 'onyx_pat_' followed by 256 base64url characters"
        " (secrets.token_urlsafe(192)). Multi-tenant deployments insert a"
        " URL-encoded tenant id and a '.' between the prefix and the body."
        " A PAT authenticates as the user against the Onyx API, including every"
        " connected document source that user can search."
    ),
    provider="onyx",
    severity="critical",
    # Source: https://github.com/onyx-dot-app/onyx/blob/main/backend/onyx/auth/pat.py
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>onyx_pat_(?:[A-Za-z0-9%_.~-]{1,189}\.)?[A-Za-z0-9_-]{256})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=3.5,  # token_urlsafe(192) bodies score ~5.8 bits; masks fall below
    context_keywords=[
        "onyx",
        "ONYX_PAT",
        "ONYX_API_KEY",
        "onyx_pat",
        "Authorization",
        "Bearer",
    ],
    known_test_values={
        # Single-character masks (the body is 256 wide).
        "onyx_pat" + "_" + "A" * 256,
        "onyx_pat" + "_" + "X" * 256,
        "onyx_pat" + "_" + "0" * 256,
        "onyx_pat" + "_" + "AB" * 128,
    },
    recommendation=(
        "Delete the token in Onyx (Settings > Personal Access Tokens), create a"
        " replacement with the shortest expiry that works, and update every"
        " script or integration that used it. Review recent searches and"
        " document-source access made with the leaked token."
    ),
    tags=["ai", "onyx", "search", "pat"],
)


ONYX_API_KEY = SecretPattern(
    id="onyx_api_key",
    name="Onyx API Key",
    description=(
        "Onyx (open-source enterprise search / AI assistant) admin-issued API"
        " key — 'on_' followed by 256 base64url characters"
        " (secrets.token_urlsafe(192)). Multi-tenant deployments insert a"
        " URL-encoded tenant id and a '.' between the prefix and the body."
        " The key authenticates a service account against the Onyx API with the"
        " role it was issued, including search over connected document sources."
    ),
    provider="onyx",
    severity="critical",
    # The 'on_' prefix is only two letters, so the body width is pinned at
    # exactly 256 and both sides carry word/'-' guards (which also keep it off
    # 'onyx_pat_' tokens). The deprecated 'dn_' prefix has no pinned width.
    # Source: https://github.com/onyx-dot-app/onyx/blob/main/backend/onyx/auth/api_key.py
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>on_(?:[A-Za-z0-9%_.~-]{1,189}\.)?[A-Za-z0-9_-]{256})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=3.5,  # token_urlsafe(192) bodies score ~5.8 bits; masks fall below
    context_keywords=[
        "onyx",
        "ONYX_API_KEY",
        "X-Onyx-Authorization",
        "api_key",
        "Authorization",
        "Bearer",
    ],
    known_test_values={
        # Single-character masks (the body is 256 wide).
        "on" + "_" + "A" * 256,
        "on" + "_" + "X" * 256,
        "on" + "_" + "0" * 256,
        "on" + "_" + "AB" * 128,
    },
    recommendation=(
        "Revoke the key in the Onyx admin panel (API Keys), issue a replacement"
        " with the narrowest role that works, and update every integration that"
        " used it. Review recent API activity made with the leaked key."
    ),
    tags=["ai", "onyx", "search", "api_key"],
)


ONYX_SCIM_TOKEN = SecretPattern(
    id="onyx_scim_token",
    name="Onyx SCIM Token",
    description=(
        "Onyx (open-source enterprise search / AI assistant) SCIM bearer token"
        " — 'onyx_scim_' followed by 64 base64url characters"
        " (secrets.token_urlsafe(48)). Multi-tenant deployments insert a"
        " URL-encoded tenant id and a '.' between the prefix and the body."
        " The token lets an identity provider create, update and deactivate"
        " users and groups across the whole Onyx workspace."
    ),
    provider="onyx",
    severity="critical",
    # Source: https://github.com/onyx-dot-app/onyx/blob/main/backend/ee/onyx/server/scim/auth.py
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>onyx_scim_(?:[A-Za-z0-9%_.~-]{1,189}\.)?[A-Za-z0-9_-]{64})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=3.5,  # token_urlsafe(48) bodies score ~5.5 bits; masks fall below
    context_keywords=[
        "onyx",
        "scim",
        "SCIM",
        "ONYX_SCIM_TOKEN",
        "Authorization",
        "Bearer",
    ],
    known_test_values={
        # Single-character masks (the body is 64 wide).
        "onyx_scim" + "_" + "A" * 64,
        "onyx_scim" + "_" + "X" * 64,
        "onyx_scim" + "_" + "0" * 64,
        "onyx_scim" + "_" + "AB" * 32,
    },
    recommendation=(
        "Revoke the SCIM token in Onyx (Admin > SCIM), generate a new one, and"
        " update it in your identity provider's provisioning settings. Audit"
        " recent user and group changes made through SCIM for accounts or"
        " group memberships you did not expect."
    ),
    tags=["ai", "onyx", "search", "scim"],
)


# ===================================================
# ANTHROPIC OAUTH REFRESH TOKEN (Claude subscription OAuth, distinct from sk-ant-api*)
# ===================================================

ANTHROPIC_OAUTH_REFRESH_TOKEN = SecretPattern(
    id="anthropic_oauth_refresh_token",
    name="Anthropic OAuth Refresh Token",
    description=(
        "Anthropic OAuth refresh token — the literal 'sk-ant-ort01-' prefix followed"
        " by 80 or more base64url characters. Issued by the Claude subscription OAuth"
        " flow and stored as the refreshToken in Claude Code's credentials file; it"
        " can mint new access tokens for the account until it is revoked, so a leak"
        " grants ongoing use of the user's Claude subscription."
    ),
    provider="anthropic",
    severity="critical",
    # Distinct from anthropic_api_key (sk-ant-api<NN>-) and anthropic_admin_api_key
    # (sk-ant-admin01-): neither matches 'sk-ant-ort01-'. Anthropic does not publish
    # the body width; sibling keys run ~95 chars, so the body is bounded at 80-200
    # and a base64url guard on both sides keeps longer runs out.
    # Pattern attribution: Betterleaks MIT (anthropic-oauth-refresh-token), secondary
    # Source: https://github.com/gitleaks/gitleaks/issues/2158
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>sk-ant-ort01-[A-Za-z0-9_-]{80,200})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.97,
    entropy_threshold=0.0,  # literal versioned prefix carries the precision
    context_keywords=[
        "anthropic",
        "claude",
        "refreshToken",
        "refresh_token",
        "claudeAiOauth",
        "credentials.json",
    ],
    # Single-character masks. Built by concatenation so no scannable token
    # literal exists in source.
    known_test_values={"sk-ant-" + "ort01-" + fill * 95 for fill in ("0", "a", "x", "X", "_", "-")},
    recommendation=(
        "Sign out of Claude Code (/logout) or revoke the session from your Claude"
        " account settings so the refresh token is invalidated, then sign in again."
        " Remove the credentials file from any repository, image or backup it leaked"
        " into and review the account for usage you do not recognise."
    ),
    tags=["ai", "anthropic", "llm", "oauth", "refresh-token"],
)


# ===================================================
# RUNWAY (RUNWAYML) API KEY (2026-12-21)
# ===================================================
# Runway's developer API key is read from RUNWAYML_API_SECRET. Runway's own
# agent-skill repo documents the value as 'key_...' and its quickstart names the
# env var and says the key is shown once. The 128-lowercase-hex body is NOT
# stated in vendor docs; it was measured on public samples, so treat the width
# as empirical.
#
# 'key_' is a generic prefix, so the anchor is the exact 128-hex width plus a
# strict boundary: a 64-hex 'key_' value (the dotenv:// URI shape in
# cloud.py) and anything longer than 128 match nothing. Context keywords lift
# the score when RUNWAYML_API_SECRET / runway sits nearby. entropy_threshold is
# 0.0 on purpose: a hex body scores ~3.8-4.0 bits and would otherwise be sunk
# by the generic entropy penalty. Confidence base 0.85 (kept >= 0.85 so the
# FP wordlist cannot sink real keys), severity high: the key spends the
# account's generation credits.

RUNWAY_API_KEY = SecretPattern(
    id="runway_api_key",
    name="Runway (RunwayML) API Key",
    description=(
        "Runway developer API key — the 'key_' prefix followed by exactly 128"
        " lowercase hex characters. Read from RUNWAYML_API_SECRET and sent as a"
        " bearer token to the Runway API; spends the account's credits on video"
        " and image generation."
    ),
    provider="runway",
    severity="high",
    # Source: https://docs.dev.runwayml.com/ (RUNWAYML_API_SECRET) and https://github.com/runwayml/runway-characters-meeting-skill/blob/main/SKILL.md ('key_' prefix); 128-hex width measured, independently authored.
    regex=re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>key_[0-9a-f]{128})"
        r"(?![0-9A-Za-z_])",
        re.ASCII,
    ),
    confidence_base=0.85,
    entropy_threshold=0.0,  # exact 128-hex width is the anchor
    context_keywords=[
        "RUNWAYML_API_SECRET",
        "RUNWAYML",
        "runway",
        "runwayml.com",
        "api.dev.runwayml.com",
    ],
    # Single-character masks. Built by concatenation so no scannable key
    # literal exists in source.
    known_test_values={"ke" + "y_" + fill * 128 for fill in ("0", "a", "f", "1")},
    recommendation=(
        "Delete the key in the Runway developer portal (dev.runwayml.com) and"
        " create a new one, then store it in RUNWAYML_API_SECRET outside source"
        " control. Review the account's credit usage for generations you did not"
        " start."
    ),
    tags=["ai", "runway", "runwayml", "video-generation"],
)


# ===================================================
# REQUESTY — API KEY (2026-12-21)
# ===================================================

# Requesty (an LLM gateway / router) publishes the exact key format on a
# dedicated "API key format" page: the literal 'rqsty-sk-' prefix, 107
# standard-base64 characters and a single '=' pad (117 total), with the
# scanner regex rqsty-sk-[A-Za-z0-9+/]{107}=. Keys minted before the prefix
# was introduced are a bare 'sk-' + the same body; that legacy form is
# deliberately NOT matched — a bare 'sk-' overlaps the OpenAI key family and
# cannot be attributed to Requesty from the text alone.
#
# Guards refuse key characters on both sides. The nine-character prefix plus
# a fixed 108-character body is self-identifying: no context or entropy gate,
# confidence_base 0.95. Severity high: the key spends the account's balance
# on upstream model providers.

REQUESTY_API_KEY = SecretPattern(
    id="requesty_api_key",
    name="Requesty API Key",
    description=(
        "Requesty LLM-gateway API key — the literal 'rqsty-sk-' prefix followed"
        " by 107 standard-base64 characters and a single '=' pad. Authenticates"
        " to the Requesty router, which bills model calls across upstream"
        " providers to the key's account."
    ),
    provider="requesty",
    severity="high",
    # Format and regex as published on Requesty's own API-key-format page
    # (legacy unprefixed 'sk-' keys not matched). Guards ours.
    # Source: https://docs.requesty.ai/features/api-key-format.md
    regex=re.compile(
        r"(?<![A-Za-z0-9_+/-])"
        r"(?P<secret>rqsty-sk-[A-Za-z0-9+/]{107}=)"
        r"(?![A-Za-z0-9+/=])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # 'rqsty-sk-' prefix + fixed 108 width carry the precision
    context_keywords=[
        "requesty",
        "REQUESTY_API_KEY",
        "router.requesty.ai",
        "api_key",
        "base_url",
        "Authorization",
    ],
    known_test_values={
        # Single-character masks — how redacted configs render this key.
        # Built by concatenation so no contiguous key-shaped literal sits in
        # source.
        "rqsty" + "-sk-" + fill * 107 + "="
        for fill in ("x", "X", "0", "a", "A")
    },
    recommendation=(
        "Delete this key in the Requesty dashboard (API Keys) and create a"
        " replacement, then update every application, agent config or CI"
        " secret that uses it. Set a spend limit on the new key and review"
        " recent usage for unexpected model calls."
    ),
    tags=["ai", "llm", "gateway", "requesty"],
)


# ===================================================
# CONTEXT7 — API KEY (2026-12-21)
# ===================================================

# Context7 (Upstash's documentation-retrieval MCP server) API keys start with
# 'ctx7sk-': the vendor's own CLI defines CONTEXT7_API_KEY_PREFIX = "ctx7sk-"
# (packages/cli/src/utils/auth.ts) and its API-keys how-to says "The format is
# ctx7sk-…". The body is a lowercase hyphenated UUID; that width was measured
# on public samples (every one was ctx7sk- + a lowercase UUID). The docs'
# 22-asterisk display mask is a mask, not the key width.
#
# Version nibble is not pinned, so a future UUID version still matches. Guards
# refuse [A-Za-z0-9_-] on both sides. confidence_base 0.95 (seven-character
# literal prefix + fixed UUID layout). Severity medium: the key draws on the
# account's request quota / billing, with no access to user data.

CONTEXT7_API_KEY = SecretPattern(
    id="context7_api_key",
    name="Context7 API Key",
    description=(
        "Context7 API key — the literal 'ctx7sk-' prefix followed by a"
        " lowercase hyphenated UUID (8-4-4-4-12 hex). Authenticates the Context7"
        " documentation MCP server / API and draws on the account's quota."
    ),
    provider="context7",
    severity="medium",
    # Prefix per the vendor's own CLI constant (CONTEXT7_API_KEY_PREFIX) and
    # API-keys how-to; UUID body measured on public samples. Guards ours.
    # Source: https://github.com/upstash/context7/blob/master/packages/cli/src/utils/auth.ts
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>ctx7sk-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # 'ctx7sk-' prefix + fixed UUID layout carry the precision
    context_keywords=[
        "context7",
        "CONTEXT7_API_KEY",
        "mcp.context7.com",
        "upstash",
        "api_key",
        "Authorization",
    ],
    known_test_values={
        # All-zero / all-x UUID placeholders. Built by concatenation so no
        # contiguous key-shaped literal sits in source.
        "ctx7" + "sk-" + "-".join(fill * n for n in (8, 4, 4, 4, 12))
        for fill in ("0", "a", "f")
    },
    recommendation=(
        "Revoke this key in the Context7 dashboard and create a replacement,"
        " then update the MCP client config (CONTEXT7_API_KEY or the"
        " --api-key argument) everywhere it is set. Check recent usage for"
        " unexpected request volume."
    ),
    tags=["ai", "mcp", "context7"],
)


# ===================================================
# DAYTONA — API KEY (2026-12-21)
# ===================================================

# Daytona (sandbox infrastructure for running AI-generated code) API keys
# start with 'dtn_': the vendor's own helm-charts repo says so in its AWS
# setup repro script ("The key starts with 'dtn_'"), for both organization
# and runner keys. The body is 64 lowercase hex; that width was measured on
# public samples (every one was dtn_ + 64 lowercase hex). Vendor placeholders
# such as 'dtn_test_only_not_real_…' are not hex and never match.
#
# Guards refuse [A-Za-z0-9_-] on both sides so the prefix cannot be carved out
# of a longer identifier, and an over-long hex run matches NOTHING.
# confidence_base 0.95. Severity high: the key creates and drives sandboxes
# (arbitrary code execution billed to the organization).

DAYTONA_API_KEY = SecretPattern(
    id="daytona_api_key",
    name="Daytona API Key",
    description=(
        "Daytona API key — the literal 'dtn_' prefix followed by exactly 64"
        " lowercase hex characters. Authenticates to the Daytona API to create,"
        " run and delete sandboxes for the owning organization."
    ),
    provider="daytona",
    severity="high",
    # Prefix per the vendor's own helm-charts AWS setup script; 64-hex width
    # measured on public samples. Guards ours.
    # Source: https://github.com/daytonaio/helm-charts/blob/main/scripts/aws-setup/test/repro.sh
    regex=re.compile(
        r"(?<![A-Za-z0-9_-])"
        r"(?P<secret>dtn_[0-9a-f]{64})"
        r"(?![A-Za-z0-9_-])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # 'dtn_' prefix + fixed 64-hex width carry the precision
    context_keywords=[
        "daytona",
        "DAYTONA_API_KEY",
        "app.daytona.io",
        "sandbox",
        "api_key",
        "Authorization",
    ],
    known_test_values={
        # Single-character masks. Built by concatenation so no contiguous
        # key-shaped literal sits in source.
        "dt" + "n_" + fill * 64
        for fill in ("0", "a", "f")
    },
    recommendation=(
        "Revoke this key in the Daytona dashboard (Keys) and create a"
        " replacement with only the permissions needed, then update every"
        " agent, SDK config or CI secret that uses it. Review recent sandbox"
        " activity for anything you did not start."
    ),
    tags=["ai", "sandbox", "daytona"],
)


# ===================================================
# ZENML SERVICE ACCOUNT API KEY (2026-12-26)
# ===================================================
# A ZenML server issues API keys to service accounts so pipelines and CI can
# authenticate without a user login. The client reads ZENML_STORE_API_KEY.
#
# THE FORMAT IS THE VENDOR'S, END TO END (Apache-2.0 source, pinned commit below):
#   constants.py          ZENML_API_KEY_PREFIX = "ZENKEY_"
#   api_key.py            encode() = prefix + base64(model_dump_json())
#   api_key_schemas.py    key = token_hex(32), id = UUID
# The payload is compact JSON, {"id":"<36-char uuid>","key":"<64 hex>"}: always
# 118 bytes, so always 160 base64 characters. '{"id":"' fixes the first nine
# ('eyJpZCI6I') and the closing '}' fixes the last four ('fQ==').
#
# The key ends in '=', so a trailing \b would fail on it; a lookahead is used.
# ZenML Pro keys ('ZENPROKEY_') have no public generator and are not matched.

ZENML_API_KEY = SecretPattern(
    id="zenml_api_key",
    name="ZenML Service Account API Key",
    description=(
        "API key for a ZenML server service account — 'ZENKEY_' followed by 160"
        " base64 characters encoding the key's ID and secret. Authenticates to"
        " the ZenML server with the permissions of that service account."
    ),
    provider="zenml",
    severity="high",
    # Source: https://github.com/zenml-io/zenml/blob/f5c887998de2b426c875f6d47d70e18a084c76b4/src/zenml/models/v2/core/api_key.py
    regex=re.compile(
        r"(?<![A-Za-z0-9_])"
        r"(?P<secret>ZENKEY_eyJpZCI6I[A-Za-z0-9+/]{147}fQ==)"
        r"(?![A-Za-z0-9+/=])",
        re.ASCII,
    ),
    confidence_base=0.95,
    entropy_threshold=0.0,  # vendor prefix, constant head/tail and exact width
    context_keywords=[
        "zenml",
        "ZENML_STORE_API_KEY",
        "ZENML_STORE_URL",
        "service_account",
        "service-account",
    ],
    known_test_values={
        # Filler payloads: the nil UUID with a single repeated hex digit.
        "ZEN"
        + "KEY_"
        + base64.b64encode(
            (
                '{"id":"00000000-0000-0000-0000-000000000000","key":"' + fill * 64 + '"}'
            ).encode()
        ).decode()
        for fill in ("0", "1", "a", "f")
    }
    | {
        # Single-character masks of the variable part.
        "ZEN" + "KEY_" + "eyJpZCI6I" + fill * 147 + "fQ=="
        for fill in ("x", "X", "A", "0")
    },
    recommendation=(
        "Rotate the key with 'zenml service-account api-key <service-account>"
        " rotate <key-name>' and leave --retain at 0 so the old key stops working"
        " immediately, or delete it if it is no longer needed. Then update"
        " ZENML_STORE_API_KEY wherever it is used and review the server for"
        " activity by that service account."
    ),
    tags=["ai", "mlops", "zenml", "api-key", "service-account"],
)


register(
    OPENAI_API_KEY,
    ANTHROPIC_API_KEY,
    ANTHROPIC_ADMIN_API_KEY,
    COHERE_API_KEY,
    HUGGINGFACE_TOKEN,
    HUGGINGFACE_ORGANIZATION_API_TOKEN,
    REPLICATE_API_TOKEN,
    GROQ_API_KEY,
    DEEPSEEK_API_KEY,
    XAI_API_KEY,
    ELEVENLABS_API_KEY,
    ASSEMBLYAI_API_KEY,
    DEEPGRAM_API_KEY,
    LANGFUSE_SECRET_KEY,
    MISTRAL_API_KEY,
    AWS_BEDROCK_LONG_LIVED_KEY,
    AWS_BEDROCK_SHORT_LIVED_KEY,
    VERCEL_AI_GATEWAY_KEY,
    WEIGHTS_AND_BIASES_V1_KEY,
    LANGSMITH_API_KEY,
    CLARIFAI_PAT,
    OPENROUTER_API_KEY,
    PERPLEXITY_API_KEY,
    ANYSCALE_API_KEY,
    BRAINTRUST_API_KEY,
    RUNPOD_API_KEY,
    BAIDU_QIANFAN_BCE_API_KEY,
    # 2026-09-07 — Firecrawl API key ('fc-' + exactly 32 hex, the width
    # pinned by the vendor's own parseApi.ts UUID re-dashing).
    FIRECRAWL_API_KEY,
    # 2026-09-19 — Helicone API key ('sk-helicone' / 'pk-helicone' + optional
    # -eu/-cp/-rl + 4 x 7 [a-z0-9], per the vendor's own apiKeyRegex.ts).
    HELICONE_API_KEY,
    # 2026-10-05 — Hack Club AI API key ('sk-hc-v1-' + 64 lowercase hex;
    # from the vendor's own key generator). Disjoint from openai_api_key.
    HACKCLUB_AI_API_KEY,
    # 2026-10-09 — MiniMax pay-as-you-go API key ('sk-api-' + 119
    # base64url; width per Betterleaks MIT). Disjoint from openai_api_key.
    MINIMAX_API_KEY,
    # 2026-10-10 — Together AI API key ('tgp_v1_' + 43 base64url; prefix per
    # the vendor's own SDK, width per the Betterleaks (MIT) rule).
    TOGETHER_API_KEY,
    # 2026-10-16 — NVIDIA API key ('nvapi-' + 64 base64url; prefix per
    # NVIDIA's own docs, width measured on public samples).
    NVIDIA_API_KEY,
    # 2026-10-17 — LlamaCloud / LlamaParse API key ('llx-' + 48 alphanumeric;
    # prefix per LlamaIndex's own docs, width measured on public samples).
    LLAMACLOUD_API_KEY,
    # 2026-10-18 — Cartesia API key ('sk_car_' / 'sk_car_admin_' + 22
    # alphanumeric; prefixes per Cartesia's own API reference, width measured
    # on public samples).
    CARTESIA_API_KEY,
    # 2026-10-19 — Browserbase API key ('bb_live_' + 27 base64url; prefix per
    # Browserbase's own docs, width measured on public samples).
    BROWSERBASE_API_KEY,
    # 2026-10-19 — Tavily API key ('tvly-' / 'tvly-dev-' + 32 alphanumeric;
    # prefixes per Tavily's own docs, width measured on public samples).
    TAVILY_API_KEY,
    # 2026-10-27 — DeepL API Free authentication key (dashed GUID + ':fx';
    # suffix per DeepL's own auth docs). Pro keys (bare GUID) are not matched.
    DEEPL_API_FREE_KEY,
    # 2026-11-02 — Cerebras Inference API key ('csk-' + 48 mixed-case
    # alphanumeric; prefix per the vendor's own docs, width measured).
    CEREBRAS_API_KEY,
    # 2026-11-02 — Dify app / dataset API key ('app-' / 'dataset-' / 'ds-' + 24
    # alphanumeric per the vendor's own generator; context-gated at 0.48
    # because 'app-' is a generic prefix).
    DIFY_API_KEY,
    # 2026-11-02 — E2B sandbox API key ('e2b_' + 40 lowercase hex per the
    # vendor's own GenerateKey(), or the 32-hex shape its seed fixtures pin).
    E2B_API_KEY,
    # 2026-11-02 — Fireworks AI API key ('fw_' + 22 or 24 alphanumeric; prefix
    # per the vendor's own CLI validator, widths measured on public samples).
    FIREWORKS_API_KEY,
    # 2026-11-09 — Vectara API key ('zut_' / 'zqt_' / 'zwt_' + 38 base64url;
    # prefixes per the vendor's docs, width measured).
    VECTARA_API_KEY,
    # 2026-11-12 — Onyx personal access token ('onyx_pat_' + optional
    # '<tenant>.' + 256 base64url; format per the vendor's own pat.py).
    ONYX_PERSONAL_ACCESS_TOKEN,
    # 2026-11-13 — Onyx API key ('on_' + optional '<tenant>.' + 256 base64url;
    # format per the vendor's own api_key.py).
    ONYX_API_KEY,
    # 2026-11-14 — Onyx SCIM token ('onyx_scim_' + optional '<tenant>.' + 64
    # base64url; format per the vendor's own scim/auth.py).
    ONYX_SCIM_TOKEN,
    # 2026-12-07 — Anthropic OAuth refresh token ('sk-ant-ort01-' + 80-200
    # base64url; the Claude Code credentials-file refreshToken).
    ANTHROPIC_OAUTH_REFRESH_TOKEN,
    # 2026-12-21 — Runway (RunwayML) API key ('key_' + exactly 128 lowercase
    # hex; prefix per the vendor's docs/skill repo, width measured).
    RUNWAY_API_KEY,
    # 2026-12-21 — Requesty API key ('rqsty-sk-' + 107 base64 + '='; format
    # and regex per the vendor's own API-key-format page; legacy 'sk-' form
    # not matched).
    REQUESTY_API_KEY,
    # 2026-12-21 — Context7 API key ('ctx7sk-' + lowercase UUID; prefix per
    # the vendor's own CLI constant, UUID width measured on public samples).
    CONTEXT7_API_KEY,
    # 2026-12-21 — Daytona API key ('dtn_' + 64 lowercase hex; prefix per the
    # vendor's own helm-charts script, width measured on public samples).
    DAYTONA_API_KEY,
    # 2026-12-26 — ZenML service account API key ('ZENKEY_' + 160 base64 of a
    # compact id/key JSON payload; per the vendor's own Apache-2.0 source).
    ZENML_API_KEY,
)
