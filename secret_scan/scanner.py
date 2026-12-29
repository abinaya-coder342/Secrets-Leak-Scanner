"""
SECRET SCAN - Secret Detection Engine
-------------------------------------
Local regex + heuristic (entropy & context-aware) engine for detecting
hardcoded credentials and sensitive information in source code.

Security guarantees:
- 100% local processing (never sends code to external APIs).
- Never executes scanned source code.
- Never returns complete raw secret values in findings or previews.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional, Tuple


# Severity ranking used for sorting, deduplication, and dashboard metrics.
SEVERITY_ORDER: Dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}

# Language-specific environment variable usage snippets for recommendations.
ENV_SNIPPETS: Dict[str, str] = {
    "python": 'import os\n{var} = os.getenv("{var}")',
    "javascript": 'const {var} = process.env.{var};',
    "typescript": 'const {var}: string = process.env.{var} ?? "";\nif (!{var}) throw new Error("Missing {var}");',
    "java": 'String {var_lower} = System.getenv("{var}");',
    "html": '<!-- Never embed secrets in HTML. Inject server-side or fetch from a protected backend API. -->',
    "json": '"secret_ref": "${{{var}}}"  // Load the real value from environment variables at runtime.',
    "yaml": '{var_lower}: "${{{var}}}"  # Inject from environment or secret manager at deploy time.',
    "env": '{var}=<set-in-deployment-secret-manager>',
    "xml": '<property name="{var}" value="${{env.{var}}}" />',
    "text": '{var}=<loaded-from-environment>',
}

SECURITY_SCORE_DISCLAIMER = (
    "This 0-100 Security Score is an automated estimate based solely on "
    "scanner findings and is not a formal security certification or penetration test."
)

REMEDIATION_STATUSES = ("Open", "In Progress", "Resolved", "Accepted Risk")

# Common placeholder tokens that indicate a template rather than a real credential.
PLACEHOLDER_EXACT = {
    "", "none", "null", "nil", "undefined", "true", "false", "nan",
    "todo", "tbd", "fixme", "changeme", "change_me", "change-me",
    "placeholder", "your_key", "your_api_key", "your-api-key",
    "your_api_key_here", "your-api-key-here", "api_key_here",
    "your_password", "your-password", "your_password_here",
    "your_secret", "your-secret", "your_secret_here",
    "your_token", "your-token", "your_token_here",
    "replace_me", "replace-me", "replace_with_your_key",
    "insert_here", "insert_key_here", "enter_password",
    "password", "passwd", "pwd", "secret", "token", "apikey", "api_key",
    "localhost", "127.0.0.1", "0.0.0.0", "admin", "root", "user", "test",
}

PLACEHOLDER_SUBSTRINGS = (
    "your_api_key", "your-api-key", "your_secret", "your-secret",
    "your_token", "your-token", "your_password", "your-password",
    "replace_with", "replace-with", "insert_your", "insert-your",
    "enter_your", "enter-your", "put_your", "put-your",
    "example_value", "my_secret_here", "<your", "{your",
    "process.env.", "os.getenv", "os.environ", "system.getenv",
    "getenv(", "config.get(", "settings.", "env[",
)

# Values that look like UI text, URL paths, or variable references rather than secrets.
# Only strictly formatted variable identifiers are matched so hardcoded fallback
# values (e.g., "${DB_PASS:-<fallback>}") and real secrets are still flagged.
NON_SECRET_VALUE_RE = re.compile(
    r"^(?:"
    r"https?://[^\s:@]+|"                                               # Plain URL without embedded credentials
    r"/[A-Za-z0-9_./-]*|"                                               # Route / file path
    r"\$\{[A-Za-z_][A-Za-z0-9_.-]*(?::-\s*)?\}|"                        # ${SECRET_NAME}, ${env.VAR}, ${VAR:-}
    r"\$\{env:[A-Za-z_][A-Za-z0-9_.-]*\}|"                              # ${env:SECRET_NAME}
    r"\$\{\{\s*(?:env|secrets|vars)\.[A-Za-z_][A-Za-z0-9_.-]*\s*\}\}|"  # ${{ secrets.VAR }}, ${{ env.VAR }}
    r"\$\{\{\{[A-Za-z_][A-Za-z0-9_.-]*\}\}\}|"                          # Python .format() escaped ${{{var}}}
    r"\$env:[A-Za-z_][A-Za-z0-9_]*|"                                    # PowerShell $env:SECRET_NAME
    r"\$\([A-Za-z_][A-Za-z0-9_.-]*\)|"                                  # $(SECRET_NAME) Make / Azure DevOps
    r"\$[A-Za-z_][A-Za-z0-9_]*|"                                        # $SECRET_NAME shell reference
    r"%[A-Za-z_][A-Za-z0-9_]*%|"                                        # %SECRET_NAME% Windows reference
    r"\{\{[A-Za-z_][A-Za-z0-9_.-]*\}\}|"                                # {{template_var}}
    r"<[^>]{1,64}>|"                                                    # <PLACEHOLDER>
    r"\*{3,}|"                                                          # ***** already masked
    r"[xX]{4,}|"                                                        # xxxx masked
    r"\.{3,}|"                                                          # ...
    r"•+|"                                                              # already bullet-masked
    r"Enter\s+.+|"                                                      # UI label/prompt text
    r"Please\s+.+"                                                      # UI message text
    r")$",
    re.IGNORECASE,
)

# Matches obvious environment variable lookup expressions on the RHS of an assignment.
ENV_READ_RE = re.compile(
    r"^\s*(?:os\.(?:getenv|environ\.get|environ\[)|process\.env\.|"
    r"System\.getenv\(|ENV\[|getenv\(|config\.|settings\.|secrets\.|vault\.)",
    re.IGNORECASE,
)

# Generic assignment rules where clearly fake placeholder strings may safely be
# identified as test fixtures. Provider-signature rules (AWS, GitHub, Stripe,
# JWT, DB URIs, Private Keys, OAuth, etc.) are NEVER suppressed by this filter.
GENERIC_ASSIGNMENT_RULES = {
    "API_KEY_ASSIGNMENT",
    "ACCESS_TOKEN_ASSIGNMENT",
    "PASSWORD_ASSIGNMENT",
    "HARDCODED_SECRET_ASSIGNMENT",
    "ENV_HARDCODED_WRITE",
    "XML_CREDENTIAL_TAG",
}

# Unmistakably fake, human-readable placeholder labels (strictly alphabetic/separator
# tokens — values with digits or credential symbols like "!", "@", "#" are NEVER
# suppressed so realistic passwords/keys stay detected even if labeled "fake").
CLEAR_FAKE_PLACEHOLDER_RE = re.compile(
    r"^(?:"
    r"(?:fake|dummy|mock|sample|placeholder|example|stub|redacted)[A-Za-z_-]*|"
    r"(?:tok|whsec|key|secret|pass|pwd|token|api|db)[_-](?:fake|dummy|mock|sample|placeholder|example|stub)[A-Za-z_-]*|"
    r"not[_-]?a?[_-]?real[_-]?[A-Za-z_-]*|"
    r"replace[_-]?with[_-]?[A-Za-z_-]*"
    r")$",
    re.IGNORECASE,
)

# Detects Python f-string / template interpolation fragments where a regex
# stopped early at an inner quote (e.g., f'PASSWORD = "{fx["key"]}"' or
# f'DB_PASSWORD = "${{DB_PASS:-{fx["key"]}}}"').
DYNAMIC_INTERPOLATION_RE = re.compile(
    r"^(?:"
    r"\{[A-Za-z_][A-Za-z0-9_.]*\[|"                                  # {fx[...  (inner-quote truncation)
    r"\{[A-Za-z_][A-Za-z0-9_.\[\]'\"-]*\}|"                          # {var} or {obj.attr}
    r"\$\{\{[A-Za-z_][A-Za-z0-9_.-]*:-\{[A-Za-z_][A-Za-z0-9_.]*\["   # ${{VAR:-{fx[...
    r")$"
)

# Matches test/fixture file paths (used only for stricter fake-placeholder
# validation — test files are NEVER skipped or excluded from scanning).
TEST_FILE_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|fixtures?)/|(?:^|/)test_[^/]+\.py$|(?:^|/)[^/]+_test\.py$|\.(?:test|spec)\.[jt]sx?$",
    re.IGNORECASE,
)

# Indicators used to reduce confidence when a credential looks like a test/sample value.
WEAK_OR_TEST_INDICATOR_RE = re.compile(
    r"(?:dummy|sample|example|demo|mock|fake|test_?key|sandbox|tutorial)",
    re.IGNORECASE,
)

COMMENT_PREFIX_RE = re.compile(r"^\s*(?:#|//|/\*|\*|<!--|;)")

# File extension to language mapping.
EXTENSION_LANGUAGE_MAP: Dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".html": "html",
    ".json": "json",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".txt": "text",
    ".env": "env",
    ".cfg": "env",
    ".ini": "env",
    ".conf": "env",
    ".xml": "xml",
}


@dataclass(frozen=True)
class DetectionRule:
    """Definition of a single regex-based secret detection rule."""

    rule_id: str
    secret_type: str
    category: str
    severity: str
    pattern: re.Pattern
    base_confidence: int
    secret_group: int = 0
    min_length: int = 4
    min_entropy: float = 0.0
    check_placeholder: bool = True
    suggested_env_var: str = "APP_SECRET"
    why_dangerous: str = ""
    solution: str = ""
    removal_steps: str = ""
    rotation_advice: str = ""


def _recommendation_bundle(
    why: str,
    solution: str,
    removal: str,
    rotation: str,
) -> Dict[str, str]:
    return {
        "why_dangerous": why,
        "solution": solution,
        "removal_steps": removal,
        "rotation_advice": rotation,
    }


RULES: List[DetectionRule] = [
    DetectionRule(
        rule_id="PRIVATE_KEY_HEADER",
        secret_type="Private Key",
        category="Cryptographic Keys",
        severity="CRITICAL",
        pattern=re.compile(
            r"-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED|ED25519)?\s*PRIVATE\s+KEY(?:\s+BLOCK)?-----"
        ),
        base_confidence=99,
        secret_group=0,
        min_length=16,
        check_placeholder=False,
        suggested_env_var="PRIVATE_KEY_PATH",
        **_recommendation_bundle(
            why="Exposed private keys allow attackers to impersonate your servers, decrypt intercepted TLS/SSH traffic, sign malicious artifacts, or gain persistent unauthorized access.",
            solution="Remove the private key from source control immediately and load it at runtime from a protected file path, OS keystore, or secrets manager (AWS Secrets Manager, HashiCorp Vault, Azure Key Vault).",
            removal="Delete the key from the file, add *.pem / *.key / id_rsa to .gitignore, and scrub it from Git history using git-filter-repo or BFG Repo-Cleaner.",
            rotation="Immediately generate a brand-new key pair, update authorized_keys / certificates / service configurations, and revoke the compromised key everywhere it is trusted.",
        ),
    ),
    DetectionRule(
        rule_id="AWS_ACCESS_KEY",
        secret_type="AWS Access Key ID",
        category="Cloud Credentials",
        severity="CRITICAL",
        pattern=re.compile(r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b"),
        base_confidence=95,
        secret_group=1,
        min_length=20,
        min_entropy=2.8,
        check_placeholder=False,
        suggested_env_var="AWS_ACCESS_KEY_ID",
        **_recommendation_bundle(
            why="Leaked AWS access keys let attackers access cloud resources such as S3 buckets, EC2 instances, IAM roles, and databases, leading to data breaches and massive billing abuse.",
            solution="Use IAM Roles (instance profiles, ECS task roles, IRSA, or OIDC federation) whenever possible, or inject credentials via environment variables / ~/.aws/credentials outside the repo.",
            removal="Delete the hardcoded key from the source file, commit the fix, purge it from Git history with git-filter-repo, and audit CloudTrail for unauthorized API calls.",
            rotation="Deactivate and delete the exposed access key in the AWS IAM console immediately, issue a new least-privilege key only if required, and monitor AWS CloudTrail logs.",
        ),
    ),
    DetectionRule(
        rule_id="AWS_SECRET_KEY",
        secret_type="AWS Secret Access Key",
        category="Cloud Credentials",
        severity="CRITICAL",
        pattern=re.compile(
            r"""(?i)\b(?:aws_?secret_?(?:access_?)?key|aws_?secret)\b\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?"""
        ),
        base_confidence=94,
        secret_group=1,
        min_length=40,
        min_entropy=3.4,
        suggested_env_var="AWS_SECRET_ACCESS_KEY",
        **_recommendation_bundle(
            why="Paired with an AWS Access Key ID, the Secret Access Key grants full programmatic control over the associated IAM principal's cloud permissions.",
            solution="Remove the secret from code and rely on IAM Roles, AWS SSO, or environment variables supplied by your CI/CD platform or secrets manager.",
            removal="Remove the assignment, check all branches and commits, rewrite Git history to eliminate the secret, and add pre-commit secret scanning.",
            rotation="Immediately deactivate the paired AWS key pair in IAM, create a replacement only if necessary, and review CloudTrail activity from the exposure window.",
        ),
    ),
    DetectionRule(
        rule_id="GITHUB_TOKEN",
        secret_type="GitHub Access Token",
        category="Access Tokens",
        severity="CRITICAL",
        pattern=re.compile(
            r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b"
        ),
        base_confidence=97,
        secret_group=1,
        min_length=24,
        min_entropy=3.2,
        suggested_env_var="GITHUB_TOKEN",
        **_recommendation_bundle(
            why="A leaked GitHub token can allow attackers to clone private repositories, push malicious code, steal CI/CD secrets, or compromise software supply chains.",
            solution="Store tokens in GitHub Actions Secrets, environment variables, or a credential vault, and use fine-grained tokens with minimal repository scopes.",
            removal="Remove the token from source code and configuration files, purge it from Git history, and verify no unauthorized commits or webhooks were added.",
            rotation="Revoke the exposed token immediately in GitHub Settings → Developer Settings → Personal Access Tokens, then issue a new scoped replacement.",
        ),
    ),
    DetectionRule(
        rule_id="STRIPE_SECRET_KEY",
        secret_type="Stripe API Key",
        category="API Keys",
        severity="CRITICAL",
        pattern=re.compile(r"\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})\b"),
        base_confidence=95,
        secret_group=1,
        min_length=22,
        min_entropy=3.0,
        suggested_env_var="STRIPE_SECRET_KEY",
        **_recommendation_bundle(
            why="Stripe secret or restricted keys allow reading customer data, issuing refunds, creating charges, and modifying billing configurations.",
            solution="Keep Stripe keys strictly server-side in environment variables or a secret manager. Never expose secret keys in client-side JS or HTML.",
            removal="Delete the hardcoded key, replace it with an environment variable lookup, purge the commit from Git history, and review Stripe audit logs.",
            rotation="Roll the compromised key immediately from the Stripe Dashboard (Developers → API keys) and update your runtime environment variables.",
        ),
    ),
    DetectionRule(
        rule_id="GOOGLE_API_KEY",
        secret_type="Google API Key",
        category="API Keys",
        severity="HIGH",
        pattern=re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
        base_confidence=92,
        secret_group=1,
        min_length=39,
        min_entropy=3.2,
        suggested_env_var="GOOGLE_API_KEY",
        **_recommendation_bundle(
            why="Exposed Google API keys can be abused to consume paid API quotas, incur unexpected cloud bills, or access unrestricted Google Cloud services.",
            solution="Move the key to environment variables and enforce strict HTTP referrer, IP address, and API restrictions in Google Cloud Console.",
            removal="Remove the key from source code/HTML, rebuild any public bundles, and scrub it from version control history.",
            rotation="Delete or regenerate the API key in Google Cloud Console → APIs & Services → Credentials and inspect quota/billing logs for unusual usage.",
        ),
    ),
    DetectionRule(
        rule_id="SLACK_TOKEN",
        secret_type="Slack Token",
        category="Access Tokens",
        severity="HIGH",
        pattern=re.compile(r"\b(xox[baprs]-[A-Za-z0-9\-]{16,})\b"),
        base_confidence=94,
        secret_group=1,
        min_length=20,
        min_entropy=3.0,
        suggested_env_var="SLACK_BOT_TOKEN",
        **_recommendation_bundle(
            why="Slack tokens grant access to workspace channels, private messages, files, and bot actions, risking sensitive internal data leakage and phishing.",
            solution="Inject Slack tokens via environment variables or secret managers and restrict bot OAuth scopes to only what is required.",
            removal="Delete the token from code, remove it from Git history, and audit Slack workspace logs for unauthorized API requests.",
            rotation="Revoke and regenerate the token in the Slack App dashboard (OAuth & Permissions) and update your deployment secrets.",
        ),
    ),
    DetectionRule(
        rule_id="OPENAI_STYLE_KEY",
        secret_type="AI / Provider API Key",
        category="API Keys",
        severity="HIGH",
        pattern=re.compile(r"\b(sk-(?!ant-)(?:proj-)?[A-Za-z0-9_\-]{20,})\b"),
        base_confidence=88,
        secret_group=1,
        min_length=23,
        min_entropy=3.3,
        suggested_env_var="OPENAI_API_KEY",
        **_recommendation_bundle(
            why="Exposed AI provider keys allow attackers to run expensive API workloads on your account and access fine-tuned models or private files.",
            solution="Store the API key in a server-side environment variable or secret manager. Proxy requests through your backend instead of calling APIs from frontend code.",
            removal="Remove the key from code, ensure .env files are gitignored, and purge exposed commits from version control.",
            rotation="Revoke the key in the provider dashboard immediately, generate a replacement key with spending limits, and review usage metrics.",
        ),
    ),
    DetectionRule(
        rule_id="SENDGRID_KEY",
        secret_type="SendGrid API Key",
        category="API Keys",
        severity="HIGH",
        pattern=re.compile(r"\b(SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,})\b"),
        base_confidence=93,
        secret_group=1,
        min_length=35,
        min_entropy=3.4,
        suggested_env_var="SENDGRID_API_KEY",
        **_recommendation_bundle(
            why="Compromised SendGrid keys enable attackers to send phishing or spam emails from your verified domain, severely damaging reputation and deliverability.",
            solution="Load the key from environment variables and assign minimum mail-send permissions.",
            removal="Delete the key from source code and configuration files, purge it from Git history, and check SendGrid activity feeds.",
            rotation="Delete the leaked key in SendGrid Settings → API Keys and create a new restricted key.",
        ),
    ),
    DetectionRule(
        rule_id="DB_CONNECTION_STRING",
        secret_type="Database Connection String",
        category="Database Credentials",
        severity="CRITICAL",
        pattern=re.compile(
            r"""\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|mssql|sqlserver|oracle|amqp|amqps)://[^/\s:'"@]*:([^/\s'"<>]+)@[^\s/@'"`<>]+(?:/[^\s'"`<>]*)?)"""
        ),
        base_confidence=93,
        secret_group=2,
        min_length=3,
        suggested_env_var="DATABASE_URL",
        **_recommendation_bundle(
            why="Database URIs with embedded credentials expose both the connection endpoint and password, potentially allowing attackers to exfiltrate, alter, or wipe production data.",
            solution="Store the full connection URI in an environment variable (DATABASE_URL) or managed secret store, and restrict database network access via VPC/firewall rules.",
            removal="Replace the hardcoded URI with an environment variable reference, delete any cached configs, and clean Git history of previous commits.",
            rotation="Change the database user's password immediately, update all connected services via secrets management, and audit database access logs.",
        ),
    ),
    DetectionRule(
        rule_id="JWT_TOKEN",
        secret_type="JWT Token",
        category="JWT Tokens",
        severity="HIGH",
        pattern=re.compile(
            r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"
        ),
        base_confidence=91,
        secret_group=1,
        min_length=36,
        min_entropy=3.4,
        suggested_env_var="AUTH_JWT_TOKEN",
        **_recommendation_bundle(
            why="Hardcoded JWTs may grant active authenticated sessions, reveal internal claims/emails/roles in the base64-encoded payload, or be replayed until expiration.",
            solution="Generate short-lived JWTs dynamically at runtime, keep signing secrets in environment variables, and never commit live bearer tokens to source control or tests.",
            removal="Delete the hardcoded token, replace test fixtures with clearly mocked placeholder strings, and remove the token from Git history.",
            rotation="Invalidate the session/token immediately, revoke refresh tokens, and rotate the JWT signing secret if compromise is suspected.",
        ),
    ),
    DetectionRule(
        rule_id="BEARER_AUTH_HEADER",
        secret_type="Bearer / Basic Auth Token",
        category="Access Tokens",
        severity="HIGH",
        pattern=re.compile(
            r"""(?i)\b(?:authorization|proxy-authorization)\b["']?\s*[:=]\s*["']?(?:Bearer|Basic)\s+([A-Za-z0-9\-._~+/=]{12,})["']?"""
        ),
        base_confidence=86,
        secret_group=1,
        min_length=12,
        min_entropy=3.0,
        suggested_env_var="API_BEARER_TOKEN",
        **_recommendation_bundle(
            why="Embedded Authorization headers grant direct authenticated access to protected APIs without requiring the attacker to obtain a username or password separately.",
            solution="Construct Authorization headers dynamically at runtime using tokens fetched from environment variables or a secure session/OAuth flow.",
            removal="Remove the hardcoded header token from code, Postman exports, or scripts, and purge affected commits from Git history.",
            rotation="Revoke or expire the exposed bearer token / credentials immediately and issue new scoped credentials.",
        ),
    ),
    DetectionRule(
        rule_id="API_KEY_ASSIGNMENT",
        secret_type="API Key",
        category="API Keys",
        severity="HIGH",
        pattern=re.compile(
            r"""(?i)(?:["'])?\b([a-z0-9_.-]*(?:api_?key|x-api-key|client_?secret|app_?key)[a-z0-9_.-]*)\b(?:["'])?\s*[:=]\s*(?:["']([^"'\r\n]{8,200})["']|([A-Za-z0-9\-._~+/=]{12,200}))"""
        ),
        base_confidence=80,
        secret_group=2,
        min_length=8,
        min_entropy=2.4,
        suggested_env_var="API_KEY",
        **_recommendation_bundle(
            why="Hardcoded API keys can be extracted from repositories or client bundles, allowing unauthorized API access, data exposure, or quota abuse.",
            solution="Externalize API keys into environment variables (.env excluded from Git) or a centralized secret management service.",
            removal="Remove the literal key value, replace it with an environment lookup, verify .env is in .gitignore, and scrub repository history.",
            rotation="Regenerate the API key in the issuing platform dashboard, invalidate the old key, and monitor API logs for anomalies.",
        ),
    ),
    DetectionRule(
        rule_id="ACCESS_TOKEN_ASSIGNMENT",
        secret_type="Access Token",
        category="Access Tokens",
        severity="HIGH",
        pattern=re.compile(
            r"""(?i)(?:["'])?\b([a-z0-9_.-]*(?:access_?token|auth_?token|refresh_?token|oauth_?token|session_?token|bearer_?token|private_?token)[a-z0-9_.-]*)\b(?:["'])?\s*[:=]\s*(?:["']([^"'\r\n]{8,256})["']|([A-Za-z0-9\-._~+/=]{12,256}))"""
        ),
        base_confidence=82,
        secret_group=2,
        min_length=8,
        min_entropy=2.5,
        suggested_env_var="ACCESS_TOKEN",
        **_recommendation_bundle(
            why="Hardcoded access or refresh tokens can be replayed by attackers to impersonate users or services and bypass standard login controls.",
            solution="Obtain tokens dynamically through secure authentication flows and store service tokens strictly in environment variables or secret vaults.",
            removal="Delete the literal token from code, add secret-scanning checks to CI/CD, and clean affected commits from Git history.",
            rotation="Revoke the exposed token (and any linked refresh tokens) immediately and re-issue fresh credentials with shorter lifetimes.",
        ),
    ),
    DetectionRule(
        rule_id="PASSWORD_ASSIGNMENT",
        secret_type="Hardcoded Password",
        category="Passwords",
        severity="HIGH",
        pattern=re.compile(
            r"""(?i)(?:["'])?\b([a-z0-9_.-]*(?:password|passwd|pwd|db_?pass|admin_?pass|root_?pass|user_?pass|app_?pass|prod_?pass)[a-z0-9_.-]*)\b(?:["'])?\s*[:=]\s*(?:["']([^"'\r\n]{4,128})["']|([^\s,;'"`#<>(){}\[\]]{6,128}))"""
        ),
        base_confidence=78,
        secret_group=2,
        min_length=4,
        min_entropy=1.8,
        suggested_env_var="APP_PASSWORD",
        **_recommendation_bundle(
            why="Plaintext passwords in source code can be discovered by anyone with repository access, enabling direct account takeover or lateral movement.",
            solution="Store passwords in environment variables or a secret manager. For user accounts, always store strong salted hashes (Argon2id or bcrypt), never plaintext.",
            removal="Remove the hardcoded password from the file, move it to runtime configuration outside version control, and purge it from Git history.",
            rotation="Change the compromised password immediately across all affected accounts and environments, and enable MFA where supported.",
        ),
    ),
    DetectionRule(
        rule_id="ENV_HARDCODED_WRITE",
        secret_type="Environment Variable Exposure",
        category="Environment Exposure",
        severity="MEDIUM",
        pattern=re.compile(
            r"""(?i)(?:os\.environ\[["']([A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASS|PWD|CRED|AUTH)[A-Z0-9_]*)["']\]|process\.env\.([A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASS|PWD|CRED|AUTH)[A-Z0-9_]*))\s*=\s*["']([^"'\r\n]{6,200})["']"""
        ),
        base_confidence=83,
        secret_group=3,
        min_length=6,
        min_entropy=2.0,
        suggested_env_var="APP_SECRET",
        **_recommendation_bundle(
            why="Assigning literal secrets directly to os.environ or process.env in source code defeats the purpose of environment variables by exposing the secret in version control.",
            solution="Define environment variables externally in your OS, container orchestrator, CI/CD secrets, or an untracked local .env file.",
            removal="Delete the hardcoded assignment from source code, supply the variable at runtime instead, and remove the exposed commit from Git history.",
            rotation="Rotate any credential that was assigned directly in source code before deploying the updated configuration.",
        ),
    ),
    DetectionRule(
        rule_id="HARDCODED_SECRET_ASSIGNMENT",
        secret_type="Hardcoded Secret",
        category="Hardcoded Secrets",
        severity="MEDIUM",
        pattern=re.compile(
            r"""(?i)(?:["'])?\b([a-z0-9_.-]*(?:secret_?key|app_?secret|signing_?key|encryption_?key|jwt_?secret|webhook_?secret|hmac_?secret|master_?key|private_?key|credentials?|auth_?secret|secret)[a-z0-9_.-]*)\b(?:["'])?\s*[:=]\s*(?:["']([^"'\r\n]{8,200})["']|([A-Za-z0-9\-._~+/=]{12,200}))"""
        ),
        base_confidence=74,
        secret_group=2,
        min_length=8,
        min_entropy=2.2,
        suggested_env_var="SECRET_KEY",
        **_recommendation_bundle(
            why="Hardcoded signing, encryption, or application secrets let attackers forge session cookies/JWTs, decrypt sensitive payloads, or spoof webhooks.",
            solution="Generate cryptographically random secrets and inject them through environment variables or a dedicated secrets vault.",
            removal="Remove the secret literal from code, use a runtime environment variable, and scrub prior commits from Git history.",
            rotation="Generate a new cryptographically secure secret (e.g., 32+ random bytes), rotate it across services, and invalidate old signed tokens/sessions.",
        ),
    ),
    DetectionRule(
        rule_id="XML_CREDENTIAL_TAG",
        secret_type="XML Hardcoded Credential",
        category="Hardcoded Secrets",
        severity="MEDIUM",
        pattern=re.compile(
            r"""(?i)<\s*(?:[a-z0-9_:-]*)(password|passwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)(?:\s[^>]*)?>\s*([^<\r\n]{6,200}?)\s*</"""
        ),
        base_confidence=77,
        secret_group=2,
        min_length=6,
        min_entropy=2.0,
        suggested_env_var="SERVICE_SECRET",
        **_recommendation_bundle(
            why="XML configuration files are frequently committed to repositories or packaged in builds, exposing embedded credentials to unauthorized readers.",
            solution="Reference environment variables or external encrypted vaults inside XML configuration files rather than storing raw secrets.",
            removal="Replace the tag value with a placeholder/environment expression, add local config overrides to .gitignore, and clean Git history.",
            rotation="Rotate the exposed credential in the target service or database immediately after removing it from configuration.",
        ),
    ),
    DetectionRule(
        rule_id="GOOGLE_OAUTH_TOKEN",
        secret_type="OAuth Access Token (Google)",
        category="OAuth Tokens",
        severity="CRITICAL",
        pattern=re.compile(r"\b(ya29\.[0-9A-Za-z\-_]{24,})\b"),
        base_confidence=95,
        secret_group=1,
        min_length=29,
        min_entropy=3.4,
        suggested_env_var="GOOGLE_OAUTH_TOKEN",
        **_recommendation_bundle(
            why="Google OAuth access tokens (ya29.*) grant direct authenticated access to Google APIs and user data according to their granted scopes.",
            solution="Never hardcode OAuth tokens. Perform OAuth authorization flows dynamically and store refresh tokens only in encrypted server-side vaults.",
            removal="Delete the token from source code, purge it from Git history, and verify authorized OAuth client activity in Google Cloud Console.",
            rotation="Revoke the exposed token immediately via Google's token revocation endpoint or Cloud Console and force re-authentication.",
        ),
    ),
    DetectionRule(
        rule_id="AZURE_STORAGE_ACCOUNT_KEY",
        secret_type="Azure Cloud Account Key",
        category="Cloud Credentials",
        severity="CRITICAL",
        pattern=re.compile(r"(?i)\bAccountKey=([A-Za-z0-9+/=]{40,90})"),
        base_confidence=96,
        secret_group=1,
        min_length=40,
        min_entropy=3.8,
        suggested_env_var="AZURE_STORAGE_KEY",
        **_recommendation_bundle(
            why="An Azure Storage AccountKey grants full administrative read/write/delete control over blobs, tables, queues, and file shares in that storage account.",
            solution="Use Azure Managed Identities, Microsoft Entra ID RBAC, or short-lived SAS tokens rather than embedding account keys in connection strings.",
            removal="Delete the hardcoded connection string, move it to Azure Key Vault or app settings, and scrub Git history.",
            rotation="Regenerate the storage account access key immediately in Azure Portal (Security + networking → Access keys).",
        ),
    ),
    DetectionRule(
        rule_id="ANTHROPIC_API_KEY",
        secret_type="Anthropic API Key",
        category="Cloud Credentials",
        severity="CRITICAL",
        pattern=re.compile(r"\b(sk-ant-[A-Za-z0-9\-_]{20,})\b"),
        base_confidence=96,
        secret_group=1,
        min_length=26,
        min_entropy=3.4,
        suggested_env_var="ANTHROPIC_API_KEY",
        **_recommendation_bundle(
            why="Exposed AI cloud API keys let attackers run unauthorized workloads, rack up high billing charges, and potentially access sensitive prompts or workspaces.",
            solution="Keep provider API keys exclusively on your backend inside environment variables or a secret manager.",
            removal="Remove the key from source code, ensure .env files are ignored in Git, and clean commit history.",
            rotation="Revoke the key in the Anthropic Console immediately and issue a new key with strict spend limits.",
        ),
    ),
    DetectionRule(
        rule_id="PACKAGE_CLOUD_TOKEN",
        secret_type="Package / Cloud Registry Token",
        category="Cloud Credentials",
        severity="HIGH",
        pattern=re.compile(
            r"\b((?:npm|pypi|dop_v1|hf)_[A-Za-z0-9_\-]{20,})\b"
        ),
        base_confidence=93,
        secret_group=1,
        min_length=23,
        min_entropy=3.3,
        suggested_env_var="REGISTRY_TOKEN",
        **_recommendation_bundle(
            why="Leaked registry or cloud platform tokens (NPM, PyPI, DigitalOcean, HuggingFace) allow supply-chain attacks, malicious package publishing, or cloud takeover.",
            solution="Store CI/CD publishing tokens in repository secrets (e.g. GitHub Actions Secrets) or use Trusted Publishing (OIDC) without static tokens.",
            removal="Remove the token from code or config files (.npmrc, .pypirc), add those dotfiles to .gitignore, and scrub Git history.",
            rotation="Revoke the compromised token immediately in the platform dashboard and monitor package/account audit logs.",
        ),
    ),
    DetectionRule(
        rule_id="TWILIO_MAILGUN_KEY",
        secret_type="Messaging Cloud Credential",
        category="Cloud Credentials",
        severity="HIGH",
        pattern=re.compile(
            r"\b((?:SK[0-9a-fA-F]{32})|(?:key-[0-9a-fA-F]{32}))\b"
        ),
        base_confidence=86,
        secret_group=1,
        min_length=34,
        min_entropy=3.1,
        suggested_env_var="MESSAGING_API_KEY",
        **_recommendation_bundle(
            why="Exposed Twilio or Mailgun credentials enable attackers to send unauthorized SMS/voice calls or phishing emails under your brand and incur heavy billing costs.",
            solution="Inject messaging API credentials via environment variables or a secret manager on the server side only.",
            removal="Remove the hardcoded key, commit the change, and purge it from Git history.",
            rotation="Delete and regenerate the API key in your Twilio or Mailgun dashboard and review outbound messaging logs.",
        ),
    ),
    DetectionRule(
        rule_id="AWS_SESSION_TOKEN",
        secret_type="AWS Session Token",
        category="Cloud Credentials",
        severity="HIGH",
        pattern=re.compile(
            r"""(?i)\baws_?session_?token\b\s*[:=]\s*["']?([A-Za-z0-9/+=]{40,})["']?"""
        ),
        base_confidence=91,
        secret_group=1,
        min_length=40,
        min_entropy=3.6,
        suggested_env_var="AWS_SESSION_TOKEN",
        **_recommendation_bundle(
            why="Temporary AWS STS session tokens grant active cloud permissions until they expire and should never be committed into code or logs.",
            solution="Let the AWS SDK fetch temporary credentials automatically from IAM Roles or local SSO profiles rather than hardcoding session tokens.",
            removal="Delete the hardcoded token from source code and purge affected commits from Git history.",
            rotation="Invalidate the session by revoking active STS sessions on the associated IAM role and rotating base credentials if exposed.",
        ),
    ),
]

# Rules where regex group 1 is the variable/key name and group 2/3 is the secret value.
KEY_VALUE_RULES = {
    "API_KEY_ASSIGNMENT",
    "ACCESS_TOKEN_ASSIGNMENT",
    "PASSWORD_ASSIGNMENT",
    "HARDCODED_SECRET_ASSIGNMENT",
}

# Variable names that usually hold non-secret metadata (headers, labels, paths, UI strings).
NON_SECRET_VAR_SUFFIXES = (
    "_url", "_uri", "_path", "_dir", "_file", "_endpoint", "_host",
    "_port", "_header", "_header_name", "_name", "_label", "_title",
    "_msg", "_message", "_prompt", "_hint", "_error", "_type", "_algo",
    "_algorithm", "_format", "_len", "_length", "_min", "_max", "_timeout",
    "_ttl", "_exp", "_expiry", "_enabled", "_flag", "_mode", "_field",
    "_column", "_param", "_route", "_prefix", "_regex", "_pattern",
    "_description", "_desc", "_help", "_placeholder", "_example_name",
)


def shannon_entropy(value: str) -> float:
    """Calculate Shannon entropy (bits per character) for a candidate secret."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def mask_secret(value: str) -> str:
    """
    Safely mask a detected secret so the complete credential is NEVER exposed.
    Shows at most a tiny prefix/suffix hint for long strings and fully masks short ones.
    """
    cleaned = value.strip()
    length = len(cleaned)
    if length == 0:
        return "••••••••"
    if length <= 6:
        return "•" * max(length, 6)
    if length <= 12:
        return f"{cleaned[:2]}{'•' * (length - 3)}{cleaned[-1]}"
    if length <= 24:
        return f"{cleaned[:4]}{'•' * 8}{cleaned[-3:]}"
    return f"{cleaned[:4]}{'•' * 10}{cleaned[-4:]}"


def mask_line_preview(
    line: str,
    secret_value: str,
    masked_value: str,
    max_len: int = 160,
    extra_masks: Optional[List[Tuple[str, str]]] = None,
) -> str:
    """
    Return a safe single-line code snippet with the detected secret — AND any
    other detected secrets on the same line — replaced by masked previews.
    """
    safe = line.rstrip("\r\n")
    replacements: List[Tuple[str, str]] = []
    if secret_value:
        replacements.append((secret_value, masked_value))
    if extra_masks:
        replacements.extend(pair for pair in extra_masks if pair[0])

    # Deduplicate and replace longest secrets first so shorter substrings do not break masking.
    seen = set()
    unique_replacements: List[Tuple[str, str]] = []
    for raw_val, masked_val in sorted(replacements, key=lambda p: len(p[0]), reverse=True):
        if raw_val not in seen:
            seen.add(raw_val)
            unique_replacements.append((raw_val, masked_val))

    for raw_val, masked_val in unique_replacements:
        safe = safe.replace(raw_val, masked_val)

    if len(safe) > max_len:
        idx = safe.find(masked_value)
        if idx != -1:
            start = max(0, idx - 40)
            end = min(len(safe), start + max_len)
            prefix = "..." if start > 0 else ""
            suffix = "..." if end < len(safe) else ""
            safe = f"{prefix}{safe[start:end]}{suffix}"
        else:
            safe = safe[: max_len - 3] + "..."
    return safe


def detect_language(code: str, filename: str = "", requested_language: str = "auto") -> str:
    """Determine the source language from explicit selection, filename, or light heuristics."""
    req = (requested_language or "auto").strip().lower()
    if req and req != "auto" and req in ENV_SNIPPETS:
        return req

    if filename:
        lower = filename.lower()
        if lower == ".env" or lower.endswith(".env"):
            return "env"
        for ext, lang in EXTENSION_LANGUAGE_MAP.items():
            if lower.endswith(ext):
                return lang

    sample = code[:1500]
    stripped = sample.strip()
    if stripped.startswith("{") or stripped.startswith("["):
        return "json"
    if re.search(r"^\s*<\?xml", sample, re.MULTILINE):
        return "xml"
    if re.search(r"<!DOCTYPE html|<html\b|<script\b", sample, re.IGNORECASE):
        return "html"
    if re.search(r"\b(def |import |from .+ import |os\.getenv)\b", sample):
        return "python"
    if re.search(r"^(?:[\w-]+:\s*(?:[^\n]*\n\s+[\w-]+:))", sample, re.MULTILINE) and filename.lower().endswith((".yml", ".yaml")):
        return "yaml"
    if re.search(r"\b(interface\s+\w+|type\s+\w+\s*=|:\s*(?:string|number|boolean)\b)", sample):
        return "typescript"
    if re.search(r"\b(const |let |var |function |process\.env|require\(|export )", sample):
        return "javascript"
    if re.search(r"\b(public class |private static |System\.getenv|String\s+\w+\s*=)", sample):
        return "java"
    if re.search(r"^[A-Z][A-Z0-9_]{2,}\s*=", sample, re.MULTILINE):
        return "env"
    return "text"


def _is_test_file(filename: str) -> bool:
    """Return True if filename appears to be a test or fixture file."""
    normalized = (filename or "").replace("\\", "/").strip()
    if not normalized:
        return False
    return bool(TEST_FILE_PATH_RE.search(normalized))


def _is_dynamic_interpolation(line: str, value: str) -> bool:
    """
    Detect runtime variable interpolations inside Python f-strings or template
    strings (e.g., f'ADMIN_PASSWORD = "{fx["key"]}"'), avoiding false positives
    without suppressing hardcoded literals inside f-strings.
    """
    val = value.strip()
    if not val:
        return False
    has_fstring = bool(re.search(r"""\bf\\?["']""", line))
    if has_fstring and DYNAMIC_INTERPOLATION_RE.match(val):
        return True
    if has_fstring and val.startswith("${{") and ":-{" in val:
        return True
    return False


def _is_fake_test_placeholder(value: str, rule_id: str, is_test_file: bool) -> bool:
    """
    Identify unmistakably fake placeholder strings in generic assignment rules.
    NEVER suppresses provider-signature rules (AWS, GitHub, Stripe, JWT, DB URIs,
    private keys, OAuth) or high-entropy random values outside test fixtures.
    """
    if rule_id not in GENERIC_ASSIGNMENT_RULES:
        return False
    val = value.strip()
    if not CLEAR_FAKE_PLACEHOLDER_RE.match(val):
        return False
    # Outside test files, still flag long high-entropy strings even if prefixed with "fake".
    if not is_test_file and len(val) > 20 and shannon_entropy(val) >= 4.1:
        return False
    return True


def _is_false_positive_value(
    value: str,
    raw_rhs: str = "",
    is_quoted: bool = True,
    is_env_file: bool = False,
) -> bool:
    """Filter out placeholders, variable references, UI strings, and non-secrets."""
    val = value.strip()
    low = val.lower()

    if low in PLACEHOLDER_EXACT:
        return True

    if any(sub in low for sub in PLACEHOLDER_SUBSTRINGS):
        return True

    if NON_SECRET_VALUE_RE.match(val):
        return True

    if raw_rhs and ENV_READ_RE.match(raw_rhs):
        return True

    # For unquoted values in source code (not .env files), skip typical variable references.
    if not is_quoted and not is_env_file:
        if any(ch in val for ch in ("(", ")", "[", "]", "{", "}", "->", "=>")):
            return True
        if re.match(r"^[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_.]*$", val, re.IGNORECASE):
            # Looks like config.password or self.api_key (attribute reference).
            return True
        if re.match(r"^[a-z_]+$", val) and "_" in val:
            # Looks like a snake_case variable name reference (e.g., db_password = default_password).
            return True
        if re.match(r"^[a-z][a-zA-Z0-9]{1,}$", val) and re.search(r"[a-z][A-Z]", val) and not re.search(r"\d", val):
            # Looks like a camelCase variable name (e.g., password = userPassword).
            return True
        if val.isalpha() and val.islower() and len(val) < 10:
            # Short all-lowercase word unquoted is usually a variable reference.
            return True

    # All identical characters (e.g., "00000000" or "aaaaaaaa").
    if len(set(val)) <= 2:
        return True

    return False


def _is_non_secret_var_name(var_name: str) -> bool:
    """Skip variable names that clearly denote metadata rather than credential values."""
    low = var_name.strip().lower()
    if any(low.endswith(suffix) for suffix in NON_SECRET_VAR_SUFFIXES):
        return True
    if low in {"password_input", "password_field", "token_type", "api_key_in", "secret_type"}:
        return True
    return False


def _compute_confidence(
    rule: DetectionRule,
    secret_value: str,
    entropy: float,
    is_comment: bool,
    is_env_file: bool,
) -> Tuple[int, str, str]:
    """
    Compute confidence score (0-100), confidence label (HIGH/MEDIUM/LOW),
    and human-readable finding status.
    """
    score = rule.base_confidence

    # Entropy bonus / penalty.
    if entropy >= 4.2:
        score += 6
    elif entropy >= 3.5:
        score += 3
    elif entropy < 2.2:
        score -= 10
    elif entropy < 2.7:
        score -= 4

    # Length bonus.
    if len(secret_value) >= 32:
        score += 4
    elif len(secret_value) < 8:
        score -= 6

    # Character diversity bonus (uppercase, lowercase, digits, symbols).
    classes = sum([
        bool(re.search(r"[a-z]", secret_value)),
        bool(re.search(r"[A-Z]", secret_value)),
        bool(re.search(r"\d", secret_value)),
        bool(re.search(r"[^A-Za-z0-9]", secret_value)),
    ])
    if classes >= 3:
        score += 3
    elif classes == 1:
        score -= 8

    # Context adjustments.
    if is_env_file and rule.rule_id in KEY_VALUE_RULES:
        score += 5
    if is_comment and rule.rule_id != "PRIVATE_KEY_HEADER":
        score -= 8
    if WEAK_OR_TEST_INDICATOR_RE.search(secret_value):
        score -= 8

    score = max(35, min(99, score))

    if score >= 82:
        label = "HIGH"
        status = "Confirmed Pattern"
    elif score >= 60:
        label = "MEDIUM"
        status = "Needs Review"
    else:
        label = "LOW"
        status = "Potential Exposure"

    return score, label, status


def _format_env_suggestion(language: str, env_var: str) -> str:
    template = ENV_SNIPPETS.get(language, ENV_SNIPPETS["text"])
    return template.format(var=env_var, var_lower=env_var.lower())


def _safe_env_var_name(raw_name: str, fallback: str) -> str:
    if not raw_name:
        return fallback
    cleaned = re.sub(r"[^A-Za-z0-9]+", "_", raw_name).strip("_").upper()
    if not cleaned or len(cleaned) < 3 or len(cleaned) > 40:
        return fallback
    return cleaned


def scan_code(
    code: str,
    language: str = "auto",
    filename: str = "",
) -> Dict[str, object]:
    """
    Scan source code text line-by-line for hardcoded secrets.

    Returns a strictly sanitized dictionary containing:
    - metadata (language, lines_scanned, total_findings, risk_score, security_status)
    - severity_counts & category_counts
    - findings (with masked previews only — NEVER raw secret values)
    - highlighted_lines (safe masked line snapshots for affected lines)
    """
    if not isinstance(code, str):
        raise ValueError("Source code must be a string.")

    detected_lang = detect_language(code, filename=filename, requested_language=language)
    is_env_file = detected_lang == "env" or filename.lower().endswith(".env")
    is_test_fixture = _is_test_file(filename)

    lines = code.splitlines()
    raw_findings: List[Dict[str, object]] = []

    for line_no, line in enumerate(lines, start=1):
        if not line.strip() or len(line) > 50000:
            continue

        is_comment = bool(COMMENT_PREFIX_RE.match(line))
        # Track character spans already matched on this line so higher-priority rules win.
        occupied_spans: List[Tuple[int, int]] = []
        line_matches: List[Tuple[Dict[str, object], str, str]] = []

        for rule in RULES:
            # Skip XML tag rule unless scanning XML/HTML/text.
            if rule.rule_id == "XML_CREDENTIAL_TAG" and detected_lang not in {"xml", "html", "text"}:
                continue

            for match in rule.pattern.finditer(line):
                span_start, span_end = match.span()
                if any(not (span_end <= s or span_start >= e) for s, e in occupied_spans):
                    continue

                var_name = ""
                is_quoted = True
                raw_rhs = ""

                if rule.rule_id in KEY_VALUE_RULES:
                    var_name = match.group(1) or ""
                    if _is_non_secret_var_name(var_name):
                        continue
                    # Group 2 is quoted value, group 3 is unquoted value.
                    if match.group(2) is not None:
                        secret_value = match.group(2)
                        is_quoted = True
                    else:
                        secret_value = match.group(3) or ""
                        is_quoted = False
                    # Inspect raw RHS snippet after '=' or ':' for env lookup detection.
                    rhs_match = re.search(r"[:=](.*)$", match.group(0))
                    raw_rhs = rhs_match.group(1).strip() if rhs_match else ""
                elif rule.rule_id == "ENV_HARDCODED_WRITE":
                    var_name = match.group(1) or match.group(2) or ""
                    secret_value = match.group(3) or ""
                elif rule.rule_id == "XML_CREDENTIAL_TAG":
                    var_name = match.group(1) or ""
                    secret_value = match.group(2) or ""
                elif rule.rule_id == "DB_CONNECTION_STRING":
                    secret_value = match.group(2) or ""
                    # Keep placeholder filtering active unless password looks real.
                else:
                    secret_value = match.group(rule.secret_group) or match.group(0)

                secret_value = secret_value.strip()
                if len(secret_value) < rule.min_length:
                    continue

                # Skip obvious placeholders and variable references.
                if rule.check_placeholder and _is_false_positive_value(
                    secret_value, raw_rhs=raw_rhs, is_quoted=is_quoted, is_env_file=is_env_file
                ):
                    continue

                # Skip dynamic Python f-string / template interpolations (not literal secrets).
                if rule.check_placeholder and _is_dynamic_interpolation(line, secret_value):
                    continue

                # Skip unmistakably fake placeholder labels in generic assignment rules
                # (provider-signature rules and genuine secrets in test files stay active).
                if _is_fake_test_placeholder(secret_value, rule.rule_id, is_test_fixture):
                    continue

                # Entropy threshold check to suppress plain English words/constants.
                entropy = shannon_entropy(secret_value)
                if entropy < rule.min_entropy:
                    continue

                # Extra check for generic PASSWORD_ASSIGNMENT inside Python/JS type annotations or defaults.
                if rule.rule_id == "PASSWORD_ASSIGNMENT" and secret_value.lower() in {
                    "string", "str", "text", "password", "optional", "required",
                }:
                    continue

                # Compute dynamic severity adjustments.
                severity = rule.severity
                if rule.rule_id == "ENV_HARDCODED_WRITE" and entropy >= 3.4 and len(secret_value) >= 16:
                    severity = "HIGH"
                if rule.rule_id == "PASSWORD_ASSIGNMENT" and len(secret_value) < 8 and entropy < 2.5:
                    severity = "MEDIUM"
                if is_comment and severity == "MEDIUM" and rule.rule_id == "HARDCODED_SECRET_ASSIGNMENT":
                    severity = "LOW"

                # Extra safeguard for LOW entropy env assignments with short text.
                if rule.rule_id == "HARDCODED_SECRET_ASSIGNMENT" and not is_quoted and entropy < 3.0:
                    continue

                confidence_score, confidence_label, status = _compute_confidence(
                    rule=rule,
                    secret_value=secret_value,
                    entropy=entropy,
                    is_comment=is_comment,
                    is_env_file=is_env_file,
                )

                masked = mask_secret(secret_value)
                env_var = _safe_env_var_name(var_name, rule.suggested_env_var)

                occupied_spans.append((span_start, span_end))

                finding_entry = {
                    "id": f"F{len(raw_findings) + len(line_matches) + 1:03d}",
                    "rule_id": rule.rule_id,
                    "filename": filename or "snippet",
                    "line_number": line_no,
                    "secret_type": rule.secret_type,
                    "category": rule.category,
                    "severity": severity,
                    "confidence": confidence_label,
                    "confidence_score": confidence_score,
                    "status": status,
                    "remediation_status": "Open",
                    "entropy": round(entropy, 2),
                    "in_comment": is_comment,
                    "masked_preview": masked,
                    "code_preview": "",
                    "recommendations": {
                        "why_dangerous": rule.why_dangerous,
                        "solution": rule.solution,
                        "removal_steps": rule.removal_steps,
                        "env_var_example": _format_env_suggestion(detected_lang, env_var),
                        "rotation_advice": rule.rotation_advice,
                    },
                }
                line_matches.append((finding_entry, secret_value, masked))

        # Apply ALL masks discovered on this line so no finding preview leaks a sibling secret.
        if line_matches:
            all_line_masks = [(raw_val, masked_val) for _, raw_val, masked_val in line_matches]
            for finding_entry, raw_val, masked_val in line_matches:
                finding_entry["code_preview"] = mask_line_preview(
                    line,
                    raw_val,
                    masked_val,
                    extra_masks=all_line_masks,
                )
                raw_findings.append(finding_entry)

    # Sort findings by severity (CRITICAL -> LOW), then confidence descending, then line number.
    raw_findings.sort(
        key=lambda f: (
            -SEVERITY_ORDER.get(str(f["severity"]), 0),
            -int(f["confidence_score"]),
            int(f["line_number"]),
        )
    )

    # Re-index IDs cleanly after sorting.
    for idx, finding in enumerate(raw_findings, start=1):
        finding["id"] = f"F{idx:03d}"

    # Aggregate statistics.
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    category_counts: Dict[str, int] = {}
    affected_lines_map: Dict[int, Dict[str, object]] = {}

    for finding in raw_findings:
        sev = str(finding["severity"])
        cat = str(finding["category"])
        ln = int(finding["line_number"])
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        category_counts[cat] = category_counts.get(cat, 0) + 1

        existing = affected_lines_map.get(ln)
        if existing is None or SEVERITY_ORDER[sev] > SEVERITY_ORDER[str(existing["severity"])]:
            affected_lines_map[ln] = {
                "line_number": ln,
                "severity": sev,
                "secret_type": finding["secret_type"],
                "masked_code": finding["code_preview"],
            }

    # Calculate risk score (0–100) and security posture label.
    weighted = (
        severity_counts["CRITICAL"] * 30
        + severity_counts["HIGH"] * 18
        + severity_counts["MEDIUM"] * 10
        + severity_counts["LOW"] * 4
    )
    risk_score = min(100, weighted)

    if severity_counts["CRITICAL"] > 0:
        security_status = "CRITICAL RISK"
    elif severity_counts["HIGH"] > 0:
        security_status = "HIGH RISK"
    elif severity_counts["MEDIUM"] > 0:
        security_status = "MODERATE RISK"
    elif severity_counts["LOW"] > 0:
        security_status = "LOW RISK"
    else:
        security_status = "SECURE"

    security_score, security_rating = compute_security_score(severity_counts, findings=raw_findings)
    validated_count = sum(
        1 for f in raw_findings
        if f.get("remediation_status", "Open") not in {"Resolved", "Accepted Risk"}
        and not f.get("is_test_placeholder", False)
    )
    highlighted_lines = [affected_lines_map[ln] for ln in sorted(affected_lines_map.keys())]

    return {
        "language": detected_lang,
        "lines_scanned": len(lines),
        "characters_scanned": len(code),
        "files_count": 1,
        "total_findings": len(raw_findings),
        "validated_findings": validated_count,
        "risk_score": risk_score,
        "security_score": security_score,
        "security_rating": security_rating,
        "security_score_disclaimer": SECURITY_SCORE_DISCLAIMER,
        "security_status": security_status,
        "severity_counts": severity_counts,
        "category_counts": category_counts,
        "findings": raw_findings,
        "highlighted_lines": highlighted_lines,
    }


def compute_security_score(
    severity_counts: Dict[str, int],
    findings: Optional[List[Dict[str, object]]] = None,
) -> Tuple[int, str]:
    """
    Calculate an estimated 0-100 Security Score based on validated findings.
    - When `findings` is provided, excludes Resolved / Accepted Risk items and
      test placeholders, and weights deductions by confidence level:
      HIGH (1.0x), MEDIUM (0.85x), LOW (0.6x).
    - Falls back to severity_counts weighting when `findings` is omitted.
    Higher is better (100 = no open validated findings detected).
    """
    severity_weights = {"CRITICAL": 25.0, "HIGH": 12.0, "MEDIUM": 6.0, "LOW": 2.0}
    confidence_factors = {"HIGH": 1.0, "MEDIUM": 0.85, "LOW": 0.6}

    if findings is not None:
        deduction = 0.0
        for f in findings:
            if f.get("remediation_status", "Open") in {"Resolved", "Accepted Risk"}:
                continue
            if f.get("is_test_placeholder", False):
                continue
            sev = str(f.get("severity", "LOW")).upper()
            conf = str(f.get("confidence", "HIGH")).upper()
            base_w = severity_weights.get(sev, 2.0)
            factor = confidence_factors.get(conf, 0.85)
            deduction += base_w * factor
        deduction_int = round(deduction)
    else:
        deduction_int = int(
            int(severity_counts.get("CRITICAL", 0)) * 25
            + int(severity_counts.get("HIGH", 0)) * 12
            + int(severity_counts.get("MEDIUM", 0)) * 6
            + int(severity_counts.get("LOW", 0)) * 2
        )

    score = max(0, min(100, 100 - deduction_int))
    if score >= 90:
        rating = "Excellent"
    elif score >= 75:
        rating = "Good"
    elif score >= 50:
        rating = "Moderate"
    else:
        rating = "Poor"
    return score, rating


def scan_realtime(code: str, language: str = "auto", filename: str = "live_editor") -> Dict[str, object]:
    """
    Lightweight scan for real-time debounced typing feedback.
    Returns suspicious line numbers, instant warnings, and live security score.
    """
    trimmed = (code or "")[:120_000]
    result = scan_code(trimmed, language=language, filename=filename)
    warnings = [
        {
            "line_number": f["line_number"],
            "secret_type": f["secret_type"],
            "severity": f["severity"],
            "confidence_score": f["confidence_score"],
            "masked_preview": f["masked_preview"],
            "message": f"Line {f['line_number']}: Potential {f['secret_type']} ({f['severity']})",
        }
        for f in result["findings"]
    ]
    suspicious_lines = sorted({int(f["line_number"]) for f in result["findings"]})
    return {
        "total_findings": result["total_findings"],
        "severity_counts": result["severity_counts"],
        "security_score": result["security_score"],
        "security_rating": result["security_rating"],
        "security_status": result["security_status"],
        "risk_score": result["risk_score"],
        "suspicious_lines": suspicious_lines,
        "warnings": warnings[:25],
    }


def scan_files(files: List[Dict[str, str]]) -> Dict[str, object]:
    """
    Scan multiple source files (folder upload or public GitHub repository)
    and return a single aggregated, strictly sanitized scan result.
    Each entry in `files` must have keys: filename, content, and optional language.
    """
    all_findings: List[Dict[str, object]] = []
    all_highlights: List[Dict[str, object]] = []
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    category_counts: Dict[str, int] = {}
    language_counts: Dict[str, int] = {}
    file_summaries: List[Dict[str, object]] = []

    total_lines = 0
    total_chars = 0

    for item in files:
        fname = str(item.get("filename") or "unknown")
        content = str(item.get("content") or "")
        lang = str(item.get("language") or "auto")
        res = scan_code(content, language=lang, filename=fname)

        total_lines += int(res["lines_scanned"])
        total_chars += int(res["characters_scanned"])
        det_lang = str(res["language"])
        language_counts[det_lang] = language_counts.get(det_lang, 0) + 1

        for sev_key in severity_counts:
            severity_counts[sev_key] += int(res["severity_counts"].get(sev_key, 0))
        for cat_key, count in res["category_counts"].items():
            category_counts[cat_key] = category_counts.get(cat_key, 0) + int(count)

        for f in res["findings"]:
            f["filename"] = fname
            all_findings.append(f)

        for hl in res["highlighted_lines"]:
            hl_copy = dict(hl)
            hl_copy["filename"] = fname
            all_highlights.append(hl_copy)

        file_summaries.append({
            "filename": fname,
            "language": det_lang,
            "lines_scanned": res["lines_scanned"],
            "total_findings": res["total_findings"],
            "security_score": res["security_score"],
            "security_status": res["security_status"],
        })

    all_findings.sort(
        key=lambda f: (
            -SEVERITY_ORDER.get(str(f["severity"]), 0),
            -int(f["confidence_score"]),
            str(f.get("filename", "")),
            int(f["line_number"]),
        )
    )
    for idx, finding in enumerate(all_findings, start=1):
        finding["id"] = f"F{idx:03d}"

    security_score, security_rating = compute_security_score(severity_counts, findings=all_findings)
    validated_count = sum(
        1 for f in all_findings
        if f.get("remediation_status", "Open") not in {"Resolved", "Accepted Risk"}
        and not f.get("is_test_placeholder", False)
    )
    weighted = (
        severity_counts["CRITICAL"] * 30
        + severity_counts["HIGH"] * 18
        + severity_counts["MEDIUM"] * 10
        + severity_counts["LOW"] * 4
    )
    risk_score = min(100, weighted)

    if severity_counts["CRITICAL"] > 0:
        security_status = "CRITICAL RISK"
    elif severity_counts["HIGH"] > 0:
        security_status = "HIGH RISK"
    elif severity_counts["MEDIUM"] > 0:
        security_status = "MODERATE RISK"
    elif severity_counts["LOW"] > 0:
        security_status = "LOW RISK"
    else:
        security_status = "SECURE"

    primary_language = (
        max(language_counts.items(), key=lambda kv: kv[1])[0]
        if language_counts
        else "text"
    )
    # Sort categories descending by frequency.
    sorted_categories = dict(sorted(category_counts.items(), key=lambda kv: (-kv[1], kv[0])))

    return {
        "language": primary_language if len(language_counts) <= 1 else "multi",
        "language_breakdown": language_counts,
        "lines_scanned": total_lines,
        "characters_scanned": total_chars,
        "files_count": len(files),
        "file_summaries": file_summaries,
        "total_findings": len(all_findings),
        "validated_findings": validated_count,
        "risk_score": risk_score,
        "security_score": security_score,
        "security_rating": security_rating,
        "security_score_disclaimer": SECURITY_SCORE_DISCLAIMER,
        "security_status": security_status,
        "severity_counts": severity_counts,
        "category_counts": sorted_categories,
        "findings": all_findings,
        "highlighted_lines": all_highlights[:120],
    }


def build_assistant_response(
    question: str,
    findings: Optional[List[Dict[str, object]]] = None,
    language: str = "python",
) -> Dict[str, object]:
    """
    Transparent, deterministic rule-based security assistant.
    Never claims to use an external LLM or AI API — runs 100% locally.
    """
    q = (question or "").strip().lower()
    active_findings = findings or []
    lang = language if language in ENV_SNIPPETS else "python"

    disclosure = (
        "Rule-Based Local Security Assistant (no external AI/LLM model is connected; "
        "responses are generated deterministically from curated cybersecurity rules and your scan data)."
    )

    if not q:
        q = "summarize findings"

    # Helper to format a single finding explanation.
    def _explain_finding(f: Dict[str, object]) -> str:
        rec = f.get("recommendations") or {}
        return (
            f"• [{f.get('severity')}] {f.get('secret_type')} in {f.get('filename', 'snippet')} "
            f"(Line {f.get('line_number')}, {f.get('confidence_score')}% confidence)\n"
            f"  Why dangerous: {rec.get('why_dangerous', '')}\n"
            f"  Fix: {rec.get('solution', '')}\n"
            f"  Rotate: {rec.get('rotation_advice', '')}"
        )

    matched_snippet = ""
    tips = [
        "Never commit .env files, private keys (*.pem, *.key), or production configs to Git.",
        "Always rotate compromised credentials immediately — deleting them from a new commit is NOT enough.",
        "Use least-privilege tokens with expiration dates and enable pre-commit secret scanning.",
    ]

    if any(k in q for k in ("git history", "bfg", "filter-repo", "remove from git", "already pushed", "committed")):
        title = "Removing Leaked Secrets from Git History"
        answer = (
            "Once a secret is pushed to Git, simply deleting it in a new commit leaves it visible in history.\n\n"
            "1. Rotate/revoke the secret FIRST in the provider console.\n"
            "2. Remove the literal value from the file and replace it with an environment variable.\n"
            "3. Rewrite Git history using git-filter-repo (recommended) or BFG Repo-Cleaner:\n"
            "   git filter-repo --replace-text replacements.txt\n"
            "4. Force-push cleaned branches and ask teammates to re-clone.\n"
            "5. Add secret files (.env, *.pem, *.key) to .gitignore and enable secret scanning."
        )
        matched_snippet = "# Add to .gitignore\n.env\n.env.*\n*.pem\n*.key\nid_rsa\nsecrets.json"
    elif any(k in q for k in ("aws", "amazon", "iam", "s3")):
        title = "Securing AWS Credentials"
        answer = (
            "Hardcoded AWS Access Keys (AKIA...) or Secret Access Keys are CRITICAL because attackers "
            "can access S3, IAM, EC2, and generate severe billing charges within minutes.\n\n"
            "• Deactivate and delete exposed keys in AWS IAM Console immediately.\n"
            "• Prefer IAM Roles, ECS Task Roles, IRSA, or AWS SSO instead of long-lived keys.\n"
            "• Audit AWS CloudTrail for unauthorized API activity during the exposure window."
        )
        matched_snippet = _format_env_suggestion(lang, "AWS_ACCESS_KEY_ID") + "\n" + _format_env_suggestion(lang, "AWS_SECRET_ACCESS_KEY")
    elif any(k in q for k in ("jwt", "oauth", "bearer", "token")):
        title = "Securing JWT, OAuth & Access Tokens"
        answer = (
            "Hardcoded JWTs, GitHub PATs, and OAuth access tokens (such as ya29.*) can be replayed to "
            "impersonate users or services and may leak claims/roles in base64-encoded JWT payloads.\n\n"
            "• Revoke the exposed token immediately at the issuing provider.\n"
            "• Use short-lived tokens with minimal scopes and rotate signing keys securely.\n"
            "• Inject tokens dynamically from environment variables or a secret manager."
        )
        matched_snippet = _format_env_suggestion(lang, "ACCESS_TOKEN")
    elif any(k in q for k in ("database", "postgres", "mysql", "mongo", "redis", "connection string")):
        title = "Securing Database Credentials"
        answer = (
            "Database connection strings with embedded passwords expose both location and login credentials.\n\n"
            "• Change the database user's password immediately.\n"
            "• Store DATABASE_URL in environment variables or a managed vault (e.g., AWS Secrets Manager).\n"
            "• Restrict database access using private VPCs, firewall allowlists, and least-privilege DB roles."
        )
        matched_snippet = _format_env_suggestion(lang, "DATABASE_URL")
    elif any(k in q for k in ("env", "environment variable", "dotenv", ".env")):
        title = "Environment Variable Best Practices"
        answer = (
            "Environment variables keep credentials outside source code so the same build can run safely "
            "across dev, staging, and production.\n\n"
            "• Store local development secrets in an untracked .env file (listed in .gitignore).\n"
            "• Commit a safe .env.example template containing variable names only — never real values.\n"
            "• Never write literal secrets into os.environ[...] or process.env.* inside code."
        )
        matched_snippet = _format_env_suggestion(lang, "API_KEY") + "\n\n# .env.example (safe to commit)\nAPI_KEY=your_api_key_here\nDATABASE_URL=postgresql://user:password@localhost:5432/app"
    elif any(k in q for k in ("private key", "ssh", "rsa", "pem", "certificate")):
        title = "Securing Private Keys"
        answer = (
            "Private keys allow attackers to impersonate servers, decrypt TLS/SSH traffic, and sign code.\n\n"
            "• Generate a new key pair and revoke/replace the compromised key immediately.\n"
            "• Never embed PEM/OPENSSH key blocks in source files or Docker images.\n"
            "• Load keys from restricted OS paths (chmod 600) or a hardware/cloud KMS."
        )
        matched_snippet = _format_env_suggestion(lang, "PRIVATE_KEY_PATH")
    elif any(k in q for k in ("critical", "explain", "summary", "summarize", "finding", "scan", "fix")):
        if not active_findings:
            title = "Scan Assessment Summary"
            answer = (
                "No vulnerabilities are currently loaded in this session.\n\n"
                "Run a code scan, multi-file upload, or public GitHub repository scan first, "
                "or ask about topics like AWS keys, JWTs, database strings, .env best practices, "
                "or removing leaked secrets from Git history."
            )
        else:
            focus = [f for f in active_findings if f.get("severity") == "CRITICAL"] if "critical" in q else active_findings
            if not focus:
                focus = active_findings[:3]
            sev_counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            for f in active_findings:
                s = str(f.get("severity", "LOW"))
                sev_counts[s] = sev_counts.get(s, 0) + 1
            score, rating = compute_security_score(sev_counts)
            title = f"Security Assistant Report ({len(active_findings)} finding(s), Score {score}/100 – {rating})"
            blocks = [_explain_finding(f) for f in focus[:4]]
            more_note = (
                f"\n\n…and {len(focus) - 4} more finding(s) visible in Scan Results."
                if len(focus) > 4
                else ""
            )
            answer = (
                f"Detected {sev_counts['CRITICAL']} Critical, {sev_counts['HIGH']} High, "
                f"{sev_counts['MEDIUM']} Medium, and {sev_counts['LOW']} Low findings.\n\n"
                + "\n\n".join(blocks)
                + more_note
            )
            first_rec = (focus[0].get("recommendations") or {})
            matched_snippet = str(first_rec.get("env_var_example") or _format_env_suggestion(lang, "APP_SECRET"))
    else:
        title = "Secure Coding Guidance"
        answer = (
            "Here is general secret-hygiene guidance based on your query:\n\n"
            "• Never hardcode credentials, tokens, passwords, or private keys in source code or frontend bundles.\n"
            "• Centralize secrets in environment variables or a dedicated vault (Vault, AWS Secrets Manager, Azure Key Vault).\n"
            "• Treat every leaked secret as compromised: remove, scrub history, rotate, and audit logs.\n\n"
            "Tip: Try asking 'Explain my critical issues', 'How do I remove secrets from Git history?', "
            "'Show env var examples', 'How to secure AWS keys?', or 'How to fix database credentials?'"
        )
        matched_snippet = _format_env_suggestion(lang, "APP_SECRET")

    return {
        "mode": "rule-based-local",
        "disclaimer": disclosure,
        "title": title,
        "answer": answer,
        "code_example": matched_snippet,
        "best_practices": tips,
    }


def generate_gitignore(stacks: List[str]) -> str:
    """Build a tailored .gitignore protecting secrets and common build artifacts."""
    normalized = {str(s).strip().lower() for s in stacks if str(s).strip()}
    if not normalized:
        normalized = {"env", "python", "node"}

    sections: List[str] = [
        "# Generated by SECRET SCAN – Developer Security Toolkit",
        "# Always verify .gitignore rules BEFORE committing code.",
        "",
        "# --- Secrets & Sensitive Keys (Recommended for ALL projects) ---",
        ".env",
        ".env.*",
        "!.env.example",
        "*.pem",
        "*.key",
        "*.p12",
        "*.pfx",
        "*.jks",
        "id_rsa",
        "id_ed25519",
        "credentials.json",
        "service-account*.json",
        "secrets.json",
        "secrets.yml",
        "secrets.yaml",
    ]

    if "python" in normalized:
        sections.extend([
            "",
            "# --- Python ---",
            "__pycache__/",
            "*.py[cod]",
            ".venv/",
            "venv/",
            "env/",
            "*.egg-info/",
            ".pytest_cache/",
            "instance/",
            "*.sqlite3",
        ])

    if "node" in normalized:
        sections.extend([
            "",
            "# --- Node.js / JavaScript / TypeScript ---",
            "node_modules/",
            "dist/",
            "build/",
            ".npmrc",
            ".yarnrc",
            "npm-debug.log*",
            "*.tsbuildinfo",
            ".next/",
        ])

    if "java" in normalized:
        sections.extend([
            "",
            "# --- Java ---",
            "target/",
            "*.class",
            "*.jar",
            "*.war",
            "application-local.properties",
            "application-secret.yml",
            ".gradle/",
        ])

    if "ide" in normalized or "os" in normalized:
        sections.extend([
            "",
            "# --- IDE & OS Files ---",
            ".vscode/",
            ".idea/",
            "*.swp",
            ".DS_Store",
            "Thumbs.db",
            "desktop.ini",
        ])

    if "logs" in normalized:
        sections.extend([
            "",
            "# --- Logs & Reports ---",
            "*.log",
            "logs/",
            "uploads/*",
            "!uploads/.gitkeep",
            "reports/secret_scan_report_*",
        ])

    return "\n".join(sections) + "\n"


def get_sample_code() -> str:
    """
    Load demo source code containing clearly fake placeholder credentials from
    the dedicated test suite module so scanner.py stores zero secret-like literals.
    """
    try:
        from tests.test_scanner import build_demo_sample_code
    except ImportError:
        from .tests.test_scanner import build_demo_sample_code
    return build_demo_sample_code()
