"""
SECRET SCAN - Automated Test Suite & Safe Demo Fixture Builder
--------------------------------------------------------------
All credentials in this file are CLEARLY FAKE test placeholders constructed
at runtime exclusively to verify secret detection, masking, false-positive
filtering, API routes, reports, and self-scan cleanliness.

Run from secret_scan/:
    python -m unittest tests.test_scanner -v
"""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

# Ensure secret_scan/ is importable regardless of current working directory.
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import app as secret_app
import scanner
from pdf_report import generate_pdf_report


def _build_fake_fixtures() -> dict[str, str]:
    """
    Construct clearly fake, non-functional placeholder strings matching
    common credential formats so every regex rule can be thoroughly tested.
    """
    return {
        "aws_access_key": "AKIA" + "0000FAKE" + "DEMO1234",
        "aws_secret_key": "FakeAwsSecret" + "Value0000Placeholder" + "1234567",
        "db_password": "FakeDbPass" + "0000!Test",
        "stripe_key": "sk_test_" + "51FakePlaceholderKeyForUnitTest0001",
        "github_token": "ghp_" + "FakeDemoToken0000111122223333AABBCC",
        "access_token": "tok_fake_" + "0a1b2c3d4e5f6g7h8i9j0k",
        "admin_password": "FakeAdminPassword" + "!00Test",
        "jwt_token": (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
            ".eyJzdWIiOiJmYWtlX3Rlc3RfdXNlciIsInJvbGUiOiJkZW1vIn0"
            ".FakeSignaturePlaceholder000011112222"
        ),
        "private_key_header": "-----BEGIN " + "RSA PRIVATE KEY-----",
        "webhook_secret": "whsec_fake_" + "0000111122223333aabbccdd",
        "google_oauth": "ya29." + "a0FakeOAuthPlaceholderToken000011112222",
        "anthropic_key": "sk-ant-" + "api03-FakeAnthropicPlaceholder00001111",
        "npm_token": "npm_" + "FakeRegistryPlaceholder000011112222",
        "azure_key": "FakeAzureStorageKey" + "Placeholder0000111122223333+==",
        "env_fallback_secret": "FakeFallbackPass" + "!99Test",
    }


def build_demo_sample_code() -> str:
    """
    Generate safe demo source code using clearly fake placeholder values for
    the web UI's 'Try Sample Demo' / 'Load Sample' buttons.
    """
    fx = _build_fake_fixtures()
    return "\n".join([
        "# SECRET SCAN Demo File - FAKE PLACEHOLDER VALUES ONLY (NEVER REAL SECRETS)",
        "import os",
        "",
        "# 1. AWS-style access key & secret (fake placeholder values)",
        f'AWS_ACCESS_KEY_ID = "{fx["aws_access_key"]}"',
        f'AWS_SECRET_ACCESS_KEY = "{fx["aws_secret_key"]}"',
        "",
        "# 2. Database connection string with fake embedded password",
        f'DATABASE_URL = "postgresql://demo_user:{fx["db_password"]}@db.example.local:5432/demo_app"',
        "",
        "# 3. Hardcoded API key and access token (fake placeholders)",
        f'STRIPE_API_KEY = "{fx["stripe_key"]}"',
        f'GITHUB_TOKEN = "{fx["github_token"]}"',
        f'ACCESS_TOKEN = "{fx["access_token"]}"',
        "",
        "# 4. Hardcoded admin password (fake placeholder)",
        f'ADMIN_PASSWORD = "{fx["admin_password"]}"',
        "",
        "# 5. JWT-like token (fake payload & signature)",
        f'AUTH_JWT = "{fx["jwt_token"]}"',
        "",
        "# 6. Private key header indicator (no key material)",
        f'PRIVATE_KEY_HEADER = "{fx["private_key_header"]}"',
        "",
        "# 7. Hardcoded environment variable exposure (fake placeholder)",
        f'os.environ["WEBHOOK_SECRET"] = "{fx["webhook_secret"]}"',
        "",
        "# Safe examples (must NOT be flagged by false-positive filters)",
        'REAL_API_KEY = os.getenv("REAL_API_KEY")',
        'SECRET_REF = "${SECRET_NAME}"',
        'TOKEN_HEADER_NAME = "Authorization"',
        'PASSWORD_LABEL = "Enter your password"',
        "",
    ])


class TestSecretScanner(unittest.TestCase):
    """Unit and integration tests for SECRET SCAN."""

    def test_self_scan_project_files_clean(self) -> None:
        """Production source files must produce zero findings without suppressing rules."""
        targets = [
            (BASE_DIR / "scanner.py", "python"),
            (BASE_DIR / "app.py", "python"),
            (BASE_DIR / "pdf_report.py", "python"),
            (BASE_DIR / "templates" / "index.html", "html"),
        ]
        for path, lang in targets:
            with self.subTest(file=path.name):
                content = path.read_text(encoding="utf-8")
                res = scanner.scan_code(content, language=lang, filename=path.name)
                self.assertEqual(
                    res["total_findings"],
                    0,
                    f"Unexpected findings in {path.name}: {res['findings']}",
                )
                self.assertEqual(res["security_score"], 100)
                self.assertEqual(res["security_rating"], "Excellent")

    def test_demo_sample_detection_and_masking(self) -> None:
        """All 10 fake demo credentials must be detected, masked, and safe lines ignored."""
        fx = _build_fake_fixtures()
        sample = scanner.get_sample_code()
        res = scanner.scan_code(sample, language="python", filename="sample_demo.py")

        self.assertEqual(res["total_findings"], 10)
        self.assertEqual(res["security_score"], 0)
        self.assertEqual(res["security_rating"], "Poor")
        self.assertIn("not a formal security certification", res["security_score_disclaimer"])
        self.assertTrue(all(f.get("remediation_status") == "Open" for f in res["findings"]))

        detected_types = {f["secret_type"] for f in res["findings"]}
        expected_types = {
            "AWS Access Key ID",
            "AWS Secret Access Key",
            "Database Connection String",
            "Stripe API Key",
            "GitHub Access Token",
            "Access Token",
            "Hardcoded Password",
            "JWT Token",
            "Private Key",
            "Environment Variable Exposure",
        }
        self.assertTrue(expected_types.issubset(detected_types), f"Got types: {detected_types}")

        # Verify NONE of the raw fake secrets appear anywhere in the serialized output.
        serialized = json.dumps(res)
        for key in (
            "aws_access_key",
            "aws_secret_key",
            "db_password",
            "stripe_key",
            "github_token",
            "access_token",
            "admin_password",
            "jwt_token",
            "webhook_secret",
        ):
            self.assertNotIn(fx[key], serialized, f"Raw value leaked for {key}")

        # Safe lines at the end of demo code must NOT be flagged.
        flagged_lines = {f["line_number"] for f in res["findings"]}
        for safe_line in (29, 30, 31, 32):
            self.assertNotIn(safe_line, flagged_lines)

    def test_env_var_references_not_flagged(self) -> None:
        """Legitimate environment variable references must NOT trigger false positives."""
        safe_cases = [
            ("json", '"secret_ref": "${SECRET_NAME}"'),
            ("json", '"secret_key": "${env:SECRET_KEY}"'),
            ("json", '"password": "${DB_PASSWORD:-}"'),
            ("yaml", 'api_key: "${API_KEY}"'),
            ("yaml", 'password: "${env:DB_PASSWORD}"'),
            ("yaml", 'api_key: "${{ secrets.API_KEY }}"'),
            ("yaml", 'password: "${{ env.DB_PASSWORD }}"'),
            ("yaml", 'secret_key: "${{ vars.SECRET_KEY }}"'),
            ("env", "API_KEY=${REAL_API_KEY}"),
            ("env", "DB_PASSWORD=$env:DB_PASS"),
            ("env", "API_TOKEN=$(AZURE_API_TOKEN)"),
            ("env", "SECRET_KEY=${SECRET_KEY:-}"),
            ("xml", "<password>${env.DB_PASSWORD}</password>"),
            ("xml", "<secret>${env:MY_SECRET}</secret>"),
            ("xml", "<password>${{secrets.DB_PASS}}</password>"),
            ("python", 'x = \'"secret_ref": "${{{var}}}"\''),
            ("python", 'secret_ref = "${SECRET_NAME}"'),
            ("python", 'api_key = os.getenv("API_KEY")'),
            ("python", 'db_password = user_password'),
            ("python", 'TOKEN_HEADER_NAME = "Authorization"'),
            ("python", 'placeholder = "your_api_key_here"'),
            ("python", 'password_label = "Enter your password"'),
        ]
        for lang, code in safe_cases:
            with self.subTest(lang=lang, code=code):
                res = scanner.scan_code(code, language=lang)
                self.assertEqual(
                    res["total_findings"],
                    0,
                    f"False positive on ({lang}) {code}: {res['findings']}",
                )

    def test_real_secrets_and_env_fallbacks_still_detected(self) -> None:
        """Ensuring env-var filtering never hides hardcoded fallbacks or invalid strings."""
        fx = _build_fake_fixtures()
        must_detect = [
            ("python", f'DB_PASSWORD = "${{DB_PASS:-{fx["env_fallback_secret"]}}}"', "PASSWORD_ASSIGNMENT"),
            ("env", f'DB_PASSWORD=${{DB_PASS:-{fx["env_fallback_secret"]}}}', "PASSWORD_ASSIGNMENT"),
            ("python", "API_" + 'KEY = "${not a var with spaces!}"', "API_KEY_ASSIGNMENT"),
            ("python", f'key = "{fx["anthropic_key"]}"', "ANTHROPIC_API_KEY"),
            ("typescript", f'const t: string = "{fx["google_oauth"]}";', "GOOGLE_OAUTH_TOKEN"),
            ("typescript", f'const n: string = "{fx["npm_token"]}";', "PACKAGE_CLOUD_TOKEN"),
            ("typescript", f'const c = "AccountKey={fx["azure_key"]}";', "AZURE_STORAGE_ACCOUNT_KEY"),
            ("yaml", f'database:\n  password: {fx["db_password"]}\n', "PASSWORD_ASSIGNMENT"),
            ("xml", f'<config><password>{fx["db_password"]}</password></config>', "XML_CREDENTIAL_TAG"),
        ]
        for lang, code, expected_rule in must_detect:
            with self.subTest(lang=lang, rule=expected_rule):
                res = scanner.scan_code(code, language=lang)
                rule_ids = {f["rule_id"] for f in res["findings"]}
                self.assertIn(expected_rule, rule_ids, f"Expected {expected_rule}, got {res['findings']}")

    def test_security_score_ratings(self) -> None:
        self.assertEqual(scanner.compute_security_score({}), (100, "Excellent"))
        self.assertEqual(scanner.compute_security_score({"HIGH": 1}), (88, "Good"))
        self.assertEqual(scanner.compute_security_score({"CRITICAL": 1, "HIGH": 1}), (63, "Moderate"))
        self.assertEqual(scanner.compute_security_score({"CRITICAL": 3}), (25, "Poor"))

        # Validated findings weighting (confidence + remediation status)
        low_conf_finding = [{"severity": "LOW", "confidence": "LOW", "remediation_status": "Open"}]
        self.assertEqual(scanner.compute_security_score({"LOW": 1}, findings=low_conf_finding), (99, "Excellent"))

        med_conf_finding = [{"severity": "HIGH", "confidence": "MEDIUM", "remediation_status": "Open"}]
        self.assertEqual(scanner.compute_security_score({"HIGH": 1}, findings=med_conf_finding), (90, "Excellent"))

        resolved_crit = [{"severity": "CRITICAL", "confidence": "HIGH", "remediation_status": "Resolved"}]
        self.assertEqual(scanner.compute_security_score({"CRITICAL": 1}, findings=resolved_crit), (100, "Excellent"))

        accepted_crit = [{"severity": "CRITICAL", "confidence": "HIGH", "remediation_status": "Accepted Risk"}]
        self.assertEqual(scanner.compute_security_score({"CRITICAL": 1}, findings=accepted_crit), (100, "Excellent"))

    def test_fake_placeholders_not_reported(self) -> None:
        """Clearly fake placeholder values in generic assignments must not trigger alerts."""
        cases = [
            ("python", ("db_password", "FakeDbPass"), "tests/test_sample.py"),
            ("python", ("admin_password", "FakeAdminPassword"), "tests/test_sample.py"),
            ("python", ("aws_secret_key", "FakeAwsSecret"), "tests/test_sample.py"),
            ("python", ("access_token", "tok_fake_"), "tests/test_sample.py"),
            ("python", ("webhook_secret", "whsec_fake_"), "tests/test_sample.py"),
            ("python", ("api_key", "dummy_api_key_placeholder"), "config.py"),
            ("python", ("secret_key", "mock_secret_value"), "tests/test_auth.py"),
            ("python", ("password", "not_a_real_password"), "tests/test_auth.py"),
            ("python", ("API_KEY", "placeholder_value"), "config.py"),
        ]
        for lang, (var_name, val), fname in cases:
            code = f'{var_name} = "{val}"'
            with self.subTest(code=code, fname=fname):
                res = scanner.scan_code(code, language=lang, filename=fname)
                self.assertEqual(res["total_findings"], 0, f"False positive: {res['findings']}")

    def test_dynamic_fstring_interpolations_not_flagged(self) -> None:
        """Python f-string variable lookups must not be flagged, while literals still are."""
        safe = (
            'line1 = f\'ADMIN_' + 'PASSWORD = "{fx["admin_password"]}"\'\n'
            'line2 = f\'DB_' + 'PASSWORD = "${{DB_PASS:-{fx["env_fallback_secret"]}}}"\'\n'
        )
        res_safe = scanner.scan_code(safe, language="python", filename="tests/test_example.py")
        self.assertEqual(res_safe["total_findings"], 0, f"Unexpected f-string FP: {res_safe['findings']}")

        # Construct a realistic-looking credential at runtime so the test verifies detection
        # without embedding a static literal password inside the test source itself.
        unsafe = f'ADMIN_PASSWORD = "{"Prod"}{"Admin#2026Real!"}"\n'
        res_unsafe = scanner.scan_code(unsafe, language="python", filename="tests/test_example.py")
        self.assertEqual(res_unsafe["total_findings"], 1)
        self.assertEqual(res_unsafe["findings"][0]["rule_id"], "PASSWORD_ASSIGNMENT")

    def test_genuine_secrets_in_test_files_still_detected(self) -> None:
        """Test files must NEVER be excluded: real-looking credentials inside tests/ are caught."""
        fx = _build_fake_fixtures()
        test_file_code = "\n".join([
            f'AWS_KEY = "{fx["aws_access_key"]}"',
            f'GH_TOKEN = "{fx["github_token"]}"',
            f'STRIPE = "{fx["stripe_key"]}"',
            f'DB_URL = "postgresql://admin:{fx["db_password"]}@db.prod.local:5432/app"',
            f'JWT = "{fx["jwt_token"]}"',
            f'PK = "{fx["private_key_header"]}"',
            f'PROD_PASS = "{"Prod"}{"S3cr3t!2026#Real"}"',
        ])
        res = scanner.scan_code(test_file_code, language="python", filename="tests/test_real_leak.py")
        rules = {f["rule_id"] for f in res["findings"]}
        for expected in (
            "AWS_ACCESS_KEY",
            "GITHUB_TOKEN",
            "STRIPE_SECRET_KEY",
            "DB_CONNECTION_STRING",
            "JWT_TOKEN",
            "PRIVATE_KEY_HEADER",
            "PASSWORD_ASSIGNMENT",
        ):
            self.assertIn(expected, rules, f"Missed {expected} inside test file! Found: {rules}")
        self.assertGreaterEqual(res["validated_findings"], 7)

    def test_full_repo_scan_zero_false_positives(self) -> None:
        """Scanning the project codebase (including tests/) yields zero false positives."""
        targets = [
            "scanner.py",
            "app.py",
            "pdf_report.py",
            "templates/index.html",
            "tests/test_scanner.py",
        ]
        files = [
            {"filename": rel, "content": (BASE_DIR / rel).read_text(encoding="utf-8")}
            for rel in targets
        ]
        res = scanner.scan_files(files)
        self.assertEqual(
            res["total_findings"],
            0,
            f"Unexpected findings in repo scan: {res['findings']}",
        )
        self.assertEqual(res["security_score"], 100)
        self.assertEqual(res["security_rating"], "Excellent")

    def test_flask_endpoints_and_reports_isolated(self) -> None:
        """Verify all Flask endpoints using an isolated temp directory (preserves user history)."""
        fx = _build_fake_fixtures()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            orig_hist = secret_app.HISTORY_FILE
            orig_rep = secret_app.REPORT_DIR
            secret_app.HISTORY_FILE = tmp / "scan_history.json"
            secret_app.REPORT_DIR = tmp / "reports"
            secret_app.REPORT_DIR.mkdir(parents=True, exist_ok=True)
            try:
                client = secret_app.app.test_client()

                # UI & Health
                home = client.get("/")
                self.assertEqual(home.status_code, 200)
                html = home.data.decode("utf-8")
                self.assertIn("<style>", html)
                self.assertIn("<script>", html)
                self.assertNotIn('rel="stylesheet"', html.lower())
                self.assertEqual(client.get("/api/health").status_code, 200)

                # Sample endpoint
                sample_res = client.get("/api/sample")
                self.assertEqual(sample_res.status_code, 200)
                self.assertIn("FAKE PLACEHOLDER VALUES", sample_res.get_json()["code"])

                # Realtime scan (must not pollute history)
                rt = client.post(
                    "/api/scan/realtime",
                    json={"code": f'API_KEY = "{fx["stripe_key"]}"', "language": "python"},
                )
                self.assertEqual(rt.status_code, 200)
                self.assertEqual(rt.get_json()["suspicious_lines"], [1])
                self.assertNotIn(fx["stripe_key"], json.dumps(rt.get_json()))
                self.assertEqual(client.get("/api/history").get_json()["count"], 0)

                # Batch upload & validation
                batch = client.post(
                    "/api/scan/batch",
                    data={
                        "files": [
                            (io.BytesIO(f'const k = "{fx["github_token"]}";'.encode()), "src/app.ts"),
                            (io.BytesIO(f"DB_PASSWORD={fx['db_password']}\n".encode()), "config/.env"),
                            (io.BytesIO(b"bin\x00data"), "src/bin.txt"),
                            (io.BytesIO(b"bad"), "src/evil.exe"),
                        ]
                    },
                    content_type="multipart/form-data",
                )
                self.assertEqual(batch.status_code, 200)
                bdata = batch.get_json()
                self.assertEqual(bdata["files_count"], 2)
                self.assertGreaterEqual(bdata["total_findings"], 2)
                self.assertEqual(list((BASE_DIR / "uploads").glob("tmp_*")), [])

                scan_id = bdata["scan_id"]
                fid = bdata["findings"][0]["id"]

                # Remediation PATCH recalculates Security Score based on remaining open findings
                old_score = bdata["security_score"]
                patch = client.patch(
                    f"/api/history/{scan_id}/finding/{fid}",
                    json={"remediation_status": "Resolved"},
                )
                self.assertEqual(patch.status_code, 200)
                patch_json = patch.get_json()
                self.assertEqual(patch_json["remediation_status"], "Resolved")
                self.assertGreater(patch_json["security_score"], old_score)
                self.assertIn(patch_json["security_rating"], ("Excellent", "Good", "Moderate", "Poor"))

                # Assistant (honest rule-based mode)
                asst = client.post("/api/assistant", json={"question": "Explain my critical issues", "scan_id": scan_id})
                self.assertEqual(asst.status_code, 200)
                self.assertEqual(asst.get_json()["mode"], "rule-based-local")

                # Toolkit .gitignore generator
                gi = client.get("/api/toolkit/gitignore?stacks=python,node,ide")
                self.assertEqual(gi.status_code, 200)
                self.assertIn(".env", gi.get_json()["content"])

                # Reports: JSON, TXT, PDF must never leak raw values
                for fmt in ("json", "txt", "pdf"):
                    rep = client.get(f"/api/report/{scan_id}/{fmt}")
                    self.assertEqual(rep.status_code, 200)
                    self.assertNotIn(fx["github_token"].encode(), rep.data)
                    self.assertNotIn(fx["db_password"].encode(), rep.data)
                    if fmt == "pdf":
                        self.assertTrue(rep.data.startswith(b"%PDF-1.4"))
                        self.assertIn(b"%%EOF", rep.data)

                # Invalid inputs
                self.assertEqual(client.post("/api/scan/code", json={"code": "   "}).status_code, 400)
                self.assertEqual(client.get(f"/api/report/{scan_id}/docx").status_code, 400)
                self.assertEqual(client.post("/api/scan/github", json={"repo_url": "https://evil.com/a/b"}).status_code, 400)
                self.assertEqual(client.post("/api/scan/github", json={"repo_url": "https://user:pass@github.com/a/b"}).status_code, 400)

                # Mocked public GitHub scan
                def fake_get(url: str, timeout: int = 12, max_bytes: int = 2_000_000) -> bytes:
                    if url == "https://api.github.com/repos/demo/sample":
                        return json.dumps({"private": False, "default_branch": "main", "stargazers_count": 5}).encode()
                    if "/git/trees/" in url:
                        return json.dumps({"tree": [{"type": "blob", "path": "app.py", "size": 120}]}).encode()
                    if url.endswith("/app.py"):
                        return f'AUTH_JWT = "{fx["jwt_token"]}"\n'.encode()
                    raise AssertionError(f"Unexpected URL: {url}")

                with mock.patch.object(secret_app, "_github_http_get", side_effect=fake_get):
                    gh = client.post("/api/scan/github", json={"repo_url": "https://github.com/demo/sample"})
                    self.assertEqual(gh.status_code, 200)
                    self.assertNotIn(fx["jwt_token"], json.dumps(gh.get_json()))

                # Dashboard aggregate check
                dash = client.get("/api/dashboard").get_json()
                self.assertEqual(dash["total_repositories"], 1)
                self.assertEqual(dash["total_files_scanned"], 3)

                # PDF standalone sanity check
                pdf_bytes = generate_pdf_report(bdata)
                self.assertTrue(pdf_bytes.startswith(b"%PDF-1.4"))
            finally:
                secret_app.HISTORY_FILE = orig_hist
                secret_app.REPORT_DIR = orig_rep


if __name__ == "__main__":
    unittest.main(verbosity=2)
