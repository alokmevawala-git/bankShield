from fastapi.testclient import TestClient
from tests.conftest import session
from app.main import app

client = TestClient(app)

def get_token(username, password):
    return session(username)["Authorization"].removeprefix("Bearer ")

def test_audit_rbac_restriction():
    analyst_token = get_token("analyst", "AnalystPass123!")
    res_analyst = client.get("/api/v1/audit", headers={"Authorization": f"Bearer {analyst_token}"})
    assert res_analyst.status_code == 403

    manager_token = get_token("manager", "ManagerPass123!")
    res_manager = client.get("/api/v1/audit", headers={"Authorization": f"Bearer {manager_token}"})
    assert res_manager.status_code == 200
    logs = res_manager.json()
    assert isinstance(logs, list)

def test_zero_credential_audit_sanitization():
    # Attempt login with secret password
    raw_secret = "LeakedP@ssw0rd999!"
    client.post("/api/v1/auth/login", json={"username": "demo_user", "password": raw_secret})

    manager_token = get_token("manager", "ManagerPass123!")
    res = client.get("/api/v1/audit?action=AUTH_LOGIN&limit=10", headers={"Authorization": f"Bearer {manager_token}"})
    assert res.status_code == 200
    logs = res.json()

    for entry in logs:
        details_str = str(entry.get("details", ""))
        assert raw_secret not in details_str

def test_grc_compliance_matrix():
    analyst_token = get_token("analyst", "AnalystPass123!")
    headers = {"Authorization": f"Bearer {analyst_token}"}

    controls = client.get("/api/v1/grc/controls", headers=headers).json()
    assert len(controls) >= 5

    matrix = client.get("/api/v1/grc/matrix", headers=headers).json()
    assert len(matrix) >= 5
    assert {(c["framework"], c["control_id"]) for c in controls} == {(m["framework"], m["control_id"]) for m in matrix}


# Every subcategory of CSF 2.0 in the functions we use, from NIST CSWP 29, Appendix A
CSF_2_0 = {f"{category}-{number}" for category, numbers in {
    "PR.AA": "01 02 03 04 05 06", "PR.DS": "01 02 10 11", "PR.PS": "01 02 03 04 05 06", "PR.IR": "01 02 03 04",
    "DE.CM": "01 02 03 06 09", "DE.AE": "02 03 04 06 07 08", "RS.MA": "01 02 03 04 05", "RS.AN": "03 06 07 08",
    "RS.CO": "02 03", "RS.MI": "01 02"}.items() for number in numbers.split()}


def test_the_catalogue_is_honest_and_uses_current_names():
    from app.detection.attack_tags import ATTACK_TAGS
    from app.services.grc_catalog import CATALOG, NIST, PCI, SUPPORTED
    assert len({(c.framework, c.control_id) for c in CATALOG}) == len(CATALOG)
    assert {c.control_id for c in CATALOG if c.framework == NIST} <= CSF_2_0
    assert not any(c.control_id.startswith("11.4") for c in CATALOG if c.framework == PCI)  # penetration testing in v4.0.1
    for c in CATALOG:
        assert bool(c.gap) == (c.status != SUPPORTED), c.control_id
        assert set(c.rules) <= set(ATTACK_TAGS) | {"ACCUMULATED_RISK"}, c.control_id
        assert len(c.control_id) <= 30 and len(c.name) <= 200

