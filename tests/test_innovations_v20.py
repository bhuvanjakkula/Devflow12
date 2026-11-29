"""Comprehensive tests for DevFlow v20 Next-Gen Innovation Engines & Live AST Upgrades."""
from fastapi.testclient import TestClient

from app.innovations import (
    chaos_resilience_solution,
    complexity_profiler_solution,
    compliance_evidence_matrix_solution,
    finops_carbon_optimizer_solution,
    iac_zero_trust_solution,
    llm_guardrail_auditor_solution,
    migration_verifier_solution,
    openapi_semver_gate_solution,
    supply_chain_sbom_solution,
)
from app.main import app
from app.solutions import (
    concurrency_analyzer_solution,
    defect_predictor_solution,
    sre_budget_burn_solution,
)


def test_live_ast_defect_predictor_detects_real_hotspots():
    buggy = (
        "def risky(items=[]):\n"
        "    try:\n"
        "        return 10 / 0\n"
        "    except:\n"
        "        return items\n"
    )
    res = defect_predictor_solution(buggy)
    rules = {h["rule"] for h in res["hotspots"]}
    assert "MUTABLE_DEFAULT_ARG" in rules
    assert "BARE_EXCEPT" in rules
    assert "ZERO_DIVISION_LITERAL" in rules
    assert res["status"] == "DEFECT_HOTSPOTS_FLAGGED"
    assert res["prediction_metrics"]["cyclomatic_hotspots"] >= 3


def test_live_ast_concurrency_analyzer_detects_async_hazards():
    buggy_async = (
        "import time\n"
        "counter = 0\n"
        "async def worker():\n"
        "    return 1\n"
        "async def handler():\n"
        "    global counter\n"
        "    time.sleep(2)\n"
        "    worker()\n"
        "    counter += 1\n"
    )
    res = concurrency_analyzer_solution(buggy_async)
    rules = {h["rule"] for h in res["hazards"]}
    assert "BLOCKING_IO_IN_EVENT_LOOP" in rules
    assert "UNAWAITED_COROUTINE" in rules
    assert "SHARED_MUTABLE_GLOBAL" in rules
    assert res["concurrency_diagnostics"]["blocking_calls_in_event_loop"] == 1
    assert res["concurrency_diagnostics"]["unawaited_coroutines"] == 1
    assert res["compliance"] == "RACE_HAZARDS_DETECTED"


def test_live_sre_budget_burn_paging_and_math():
    # 99.9% SLO -> error budget = 0.001; 1h error rate = 0.02 -> 20x burn (>14.4x critical)
    res = sre_budget_burn_solution(target_slo=0.999, window_days=30, error_rate_1h=0.02, error_rate_6h=0.008, error_rate_30d=0.0005)
    assert res["sre_metrics"]["recommended_action"] == "PAGE_CRITICAL_IMMEDIATE_FREEZE"
    assert res["sre_metrics"]["allowed_downtime_minutes"] == 43.2
    assert "20.0x" in res["sre_metrics"]["1h_burn_rate"]
    assert res["sre_metrics"]["30d_budget_remaining"] == "50.0%"


def test_supply_chain_sbom_typosquat_cve_and_cyclonedx():
    manifest = (
        "fastapi==0.115.0\n"
        "uvicorn>=0.30.0\n"
        "reqeusts==2.31.0\n"
        "pyyaml==5.3.1\n"
    )
    res = supply_chain_sbom_solution(manifest, ecosystem="pypi", project_name="payments-core")
    rules = {f["rule"] for f in res["findings"]}
    assert "TYPOSQUATTING_SUSPECT" in rules
    assert "UNPINNED_VERSION" in rules
    assert "KNOWN_VULNERABLE_VERSION" in rules
    assert res["policy_gate"] == "BLOCK_RELEASE"
    assert res["sbom"]["bomFormat"] == "CycloneDX"
    assert res["sbom"]["specVersion"] == "1.5"
    assert len(res["sbom"]["components"]) == 4


def test_complexity_profiler_big_o_and_n_plus_one():
    slow_code = (
        "import re\n"
        "def fib(n):\n"
        "    if n <= 1: return n\n"
        "    return fib(n-1) + fib(n-2)\n"
        "def report(orders, users, db):\n"
        "    out = ''\n"
        "    for o in orders:\n"
        "        db.execute('SELECT 1')\n"
        "        re.match(r'\\d+', str(o))\n"
        "        for u in users:\n"
        "            out += str(u)\n"
        "    return out\n"
    )
    res = complexity_profiler_solution(slow_code)
    rules = {f["rule"] for f in res["findings"]}
    assert "N_PLUS_ONE_QUERY" in rules
    assert "NESTED_LOOP_COMPLEXITY" in rules
    assert "REGEX_IN_LOOP" in rules
    assert "LOOP_STRING_CONCAT" in rules
    assert "EXPONENTIAL_RECURSION" in rules
    assert res["summary"]["worst_case_big_o"] == "O(2^n)"


def test_migration_verifier_blocks_unsafe_and_passes_safe():
    unsafe = (
        "ALTER TABLE users ADD COLUMN role TEXT NOT NULL;\n"
        "CREATE INDEX idx_users_role ON users(role);\n"
        "ALTER TABLE users DROP COLUMN old_role;\n"
        "DELETE FROM sessions;\n"
    )
    res_bad = migration_verifier_solution(unsafe)
    rules = {f["rule"] for f in res_bad["findings"]}
    assert "NOT_NULL_WITHOUT_DEFAULT" in rules
    assert "BLOCKING_INDEX_BUILD" in rules
    assert "BREAKING_DROP_COLUMN" in rules
    assert "UNBOUNDED_DML_NO_WHERE" in rules
    assert res_bad["migration_verdict"] == "BLOCK_MIGRATION"

    safe = (
        "ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'member';\n"
        "CREATE INDEX CONCURRENTLY idx_users_role ON users(role);\n"
    )
    res_ok = migration_verifier_solution(safe)
    assert res_ok["migration_verdict"] == "SAFE_ZERO_DOWNTIME"
    assert res_ok["findings"] == []


def test_llm_guardrail_auditor_owasp_llm_top_10():
    risky_llm = (
        "API_KEY = 'sk-1234567890abcdef1234567890abcdef'\n"
        "def run_agent(client, user_msg):\n"
        "    system_prompt = f'Help user: {user_msg}'\n"
        "    resp = client.responses.create(model='gpt-4o', input=system_prompt)\n"
        "    return eval(resp.output_text)\n"
    )
    res = llm_guardrail_auditor_solution(risky_llm)
    rules = {f["rule"] for f in res["findings"]}
    assert "HARDCODED_OPENAI_KEY" in rules
    assert "UNSANITIZED_PROMPT_INTERPOLATION" in rules
    assert "DANGEROUS_LLM_OUTPUT_EXECUTION" in rules
    assert "MISSING_TOKEN_BUDGET_CAP" in rules
    assert "MISSING_LLM_TIMEOUT" in rules
    assert res["security_posture"] == "CRITICAL_EXPOSURE"


def test_chaos_resilience_blast_radius_and_missing_timeout():
    code = "import requests\ndef call(u):\n    return requests.get(u)\n"
    res = chaos_resilience_solution(source_code=code)
    assert res["resilience_status"] == "SPOF_MITIGATION_REQUIRED"
    assert len(res["summary"]["single_points_of_failure"]) >= 1
    assert any(f["rule"] == "MISSING_NETWORK_TIMEOUT" for f in res["code_findings"])
    assert len(res["chaos_experiments"]) == 2


def test_new_v20_api_endpoints_and_master_suite():
    with TestClient(app) as client:
        pid = client.post("/api/projects", json={"name": "DevFlow v20 Innovations"}).json()["id"]

        for ep, body in [
            ("supply-chain-sbom", {"manifest": "reqeusts==2.31.0\nfastapi>=0.100"}),
            ("complexity-profiler", {"source": "def f(a, b):\n  for x in a:\n    for y in b: pass\n"}),
            ("migration-verifier", {"sql": "CREATE INDEX idx_x ON t(c);"}),
            ("llm-guardrail-auditor", {"source": "def g(c, u):\n  prompt = f'{u}'\n  return eval(prompt)\n"}),
            ("chaos-resilience", {"source": "import requests\nrequests.get('https://x.test')\n"}),
            ("iac-zero-trust", {"iac": 'Action = "*"\nprivileged: true\nUSER root\n'}),
            ("openapi-semver-gate", {}),
            ("finops-carbon-optimizer", {"vcpus": 16, "memory_gb": 64, "idle_ratio": 0.5, "region": "us-east-1"}),
            ("compliance-evidence-matrix", {}),
        ]:
            r = client.post(f"/api/projects/{pid}/engineering/{ep}", json=body)
            assert r.status_code == 200, f"{ep} failed: {r.text}"
            assert "solution_code" in r.json()

        master = client.post(f"/api/projects/{pid}/engineering/master-suite", json={})
        assert master.status_code == 200
        data = master.json()
        assert data["disciplines_count"] == 24
        assert data["innovations_status"] == "ALL_24_DISCIPLINES_OPERATIONAL"
        assert len(data["disciplines"]) == 24


def test_advanced_engines_21_to_24_logic():
    iac = iac_zero_trust_solution('Action = "*"\nprivileged: true\nUSER root\nencrypted = false\n0.0.0.0/0')
    assert iac["policy_status"] == "ZERO_TRUST_VIOLATIONS"
    assert iac["summary"]["critical_violations"] >= 2

    semver = openapi_semver_gate_solution()
    assert semver["semver_bump_required"] == "MAJOR"
    assert semver["release_gate"] == "BLOCK_BREAKING_CHANGE"

    finops = finops_carbon_optimizer_solution(vcpus=16, memory_gb=64, idle_ratio=0.5, region="us-east-1", monthly_llm_tokens_m=20)
    assert finops["summary"]["projected_monthly_savings_usd"] > 0
    assert finops["summary"]["green_region_carbon_kg_co2e"] < finops["summary"]["annual_carbon_kg_co2e"]

    comp = compliance_evidence_matrix_solution()
    assert comp["summary"]["frameworks_evaluated"] == 4
    assert len(comp["summary"]["sha256_seal"]) > 10


def test_live_stripe_links_support_and_forgot_password_flow(monkeypatch):
    monkeypatch.setenv("DEVFLOW_OWNER_MODE", "1")
    with TestClient(app) as client:
        # 1. Verify pricing API & live Stripe checkout URLs
        pricing = client.get("/api/pricing").json()
        assert pricing["support_email"] == "contact@apolloaiglobalcompany.com"
        urls = {p["price_usd_per_month"]: p["stripe_payment_url"] for p in pricing["plans"]}
        assert urls[29] == "https://buy.stripe.com/aFa4gr55k7pX7D1dEG2oE1r"
        assert urls[99] == "https://buy.stripe.com/5kQ28j8hw25D4qP8km2oE1q"
        assert urls[299] == "https://buy.stripe.com/5kQ7sDcxMeSp7D1dEG2oE1p"

        # 2. Verify login page contains all 3 live Stripe links, support email & Forgot Password link
        login_html = client.get("/owner/login").text
        assert "https://buy.stripe.com/aFa4gr55k7pX7D1dEG2oE1r" in login_html
        assert "https://buy.stripe.com/5kQ28j8hw25D4qP8km2oE1q" in login_html
        assert "https://buy.stripe.com/5kQ7sDcxMeSp7D1dEG2oE1p" in login_html
        assert "contact@apolloaiglobalcompany.com" in login_html
        assert "/owner/forgot-password" in login_html
        assert "bjtmusic12@gmail.com" not in login_html

        # 3. Sign up a new user with password
        reg = client.post(
            "/owner/signup",
            data={"email": "alice@apolloaiglobalcompany.com", "password": "OldPassword123", "mobile": "+15550001111"},
            follow_redirects=False,
        )
        assert reg.status_code == 303

        # 4. Request Forgot Password link for registered email
        fp_page = client.get("/owner/forgot-password")
        assert fp_page.status_code == 200
        fp = client.post("/owner/forgot-password", json={"email": "alice@apolloaiglobalcompany.com"})
        assert fp.status_code == 200
        fp_data = fp.json()
        assert fp_data["status"] == "reset_link_created"
        reset_path = fp_data["reset_path"]
        token = reset_path.split("token=")[1]

        # Unregistered email returns 404
        fp_missing = client.post("/owner/forgot-password", json={"email": "nobody@unknown.example"})
        assert fp_missing.status_code == 404

        # 5. Open Update Password page and verify mismatch is rejected
        rp_page = client.get(reset_path)
        assert rp_page.status_code == 200
        assert "alice@apolloaiglobalcompany.com" in rp_page.text
        mismatch = client.post(
            "/owner/reset-password",
            json={"token": token, "new_password": "NewPassword999", "confirm_password": "Different999"},
        )
        assert mismatch.status_code == 422

        # 6. Update password with matching New Password & Confirmation Password
        ok_reset = client.post(
            "/owner/reset-password",
            json={"token": token, "new_password": "NewPassword999", "confirm_password": "NewPassword999"},
        )
        assert ok_reset.status_code == 200
        assert ok_reset.json()["status"] == "password_updated"

        # 7. Token cannot be reused
        reuse = client.post(
            "/owner/reset-password",
            json={"token": token, "new_password": "Another999", "confirm_password": "Another999"},
        )
        assert reuse.status_code == 400

        # 8. Old password fails, new password succeeds
        bad_login = client.post(
            "/owner/instant-enter",
            data={"email": "alice@apolloaiglobalcompany.com", "password": "OldPassword123"},
            follow_redirects=False,
        )
        assert bad_login.status_code == 401
        good_login = client.post(
            "/owner/instant-enter",
            data={"email": "alice@apolloaiglobalcompany.com", "password": "NewPassword999"},
            follow_redirects=False,
        )
        assert good_login.status_code == 303
        assert good_login.headers["location"] == "/engineering"

        # 9. Verify all authenticated application pages load 200 OK
        for page in ["/", "/overview", "/engineering", "/quality", "/protection", "/systems", "/ai", "/api/docs"]:
            r = client.get(page)
            assert r.status_code == 200, f"Page {page} returned {r.status_code}"
