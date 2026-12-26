import ipaddress
import uuid

from fastapi.testclient import TestClient
from app.main import app

from tests.conftest import INGEST_HEADERS

client = TestClient(app, client=("127.0.0.1", 50000))  # a trusted proxy, so X-Forwarded-For counts

def get_analyst_token():
    res = client.post("/api/v1/auth/login", json={"username": "analyst", "password": "AnalystPass123!"})
    return res.json()["access_token"]

def get_customer_token():
    res = client.post("/api/v1/auth/login", json={"username": "demo_user", "password": "UserPass123!"})
    return res.json()["access_token"]

def test_command_injection_heuristic_and_auto_quarantine():
    """
    Verifies that command injection triggers a critical detection, and that the second attempt (not the first)
    puts the source IP into automatic IPS quarantine.
    """
    offending_ip = f"2001:db8:77::0{uuid.uuid4().hex[:3]}"  # new every time: risk is remembered between test runs. The 0 is dropped when stored
    payload = {
        "source": "web",
        "event_type": "web_request",
        "username": "unknown_actor",
        "source_ip": offending_ip,
        "resource": "/api/v1/system/diagnostics?ping=127.0.0.1; cat /etc/passwd",
        "severity": "critical",
        "metadata": {"query": "127.0.0.1; cat /etc/passwd"}
    }

    res = client.post("/api/v1/events", json=payload, headers=INGEST_HEADERS)
    assert res.status_code == 201
    assert res.json()["detections_triggered"] >= 1

    token = get_analyst_token()
    status_url = f"/api/v1/ips/status/{offending_ip}"
    assert client.get(status_url, headers={"Authorization": f"Bearer {token}"}).json()["is_blocked"] is False
    assert client.post("/api/v1/events", json=payload, headers=INGEST_HEADERS).status_code == 201

    # Check that detection was created
    detections = client.get(
        "/api/v1/detections?rule_name=COMMAND_INJECTION_EXPLOIT",
        headers={"Authorization": f"Bearer {token}"}
    ).json()
    assert len(detections) >= 1
    assert detections[0]["severity"] == "critical"
    assert detections[0]["confidence_score"] == 0.95

    # Check that offending IP is now in active quarantine
    status_res = client.get(
        f"/api/v1/ips/status/{offending_ip}",
        headers={"Authorization": f"Bearer {token}"}
    )
    assert status_res.status_code == 200
    assert status_res.json()["is_blocked"] is True

    # Check that subsequent HTTP request with this IP header receives HTTP 403 Forbidden from IPS middleware
    blocked_req = client.get(
        "/api/v1/auth/me",
        headers={
            "X-Forwarded-For": offending_ip,
            "Authorization": f"Bearer {token}"
        }
    )
    assert blocked_req.status_code == 403
    assert blocked_req.json()["code"] == "SECURITY_QUARANTINE"

    # Clean up / unblock
    unblock_res = client.delete(
        f"/api/v1/ips/unblock/{offending_ip}",
        headers={"Authorization": f"Bearer {token}"}
    )
    assert unblock_res.status_code == 200

def test_path_traversal_detection_heuristic():
    """Verifies directory traversal / LFI detection."""
    payload = {
        "source": "web",
        "event_type": "file_access",
        "username": "probe_bot",
        "source_ip": "192.168.10.99",
        "resource": "/api/v1/reports/download?file=../../../../etc/shadow",
        "severity": "high",
        "metadata": {"file_param": "../../../../etc/shadow"}
    }
    res = client.post("/api/v1/events", json=payload, headers=INGEST_HEADERS)
    assert res.status_code == 201
    assert res.json()["detections_triggered"] >= 1

    token = get_analyst_token()
    detections = client.get(
        "/api/v1/detections?rule_name=PATH_TRAVERSAL_INDICATOR",
        headers={"Authorization": f"Bearer {token}"}
    ).json()
    assert len(detections) >= 1
    assert detections[0]["severity"] == "high"

def test_network_recon_detection_heuristic():
    """Verifies automated scanning tool user-agent detection."""
    payload = {
        "source": "web",
        "event_type": "web_request",
        "username": "scanner_ip",
        "source_ip": "172.16.50.12",
        "resource": "/api/v1/debug/vars",
        "severity": "medium",
        "metadata": {"user_agent": "sqlmap/1.6.4#stable (https://sqlmap.org)"}
    }
    res = client.post("/api/v1/events", json=payload, headers=INGEST_HEADERS)
    assert res.status_code == 201

    token = get_analyst_token()
    detections = client.get(
        "/api/v1/detections?rule_name=NETWORK_RECON_SCANNER",
        headers={"Authorization": f"Bearer {token}"}
    ).json()
    assert len(detections) >= 1
    assert detections[0]["severity"] == "high"

def test_ips_manual_quarantine_and_unblock_flow():
    """Verifies manual analyst ban, middleware drop, and manual release."""
    target_ip = "198.51.100.88"
    token = get_analyst_token()

    # 1. Manually quarantine target IP
    block_res = client.post(
        "/api/v1/ips/block",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "ip_address": target_ip,
            "reason": "Hostile brute force detected by analyst manual review",
            "expires_in_hours": 1
        }
    )
    assert block_res.status_code == 201
    assert block_res.json()["ip_address"] == target_ip
    assert block_res.json()["is_active"] is True

    # 2. Inbound request from this IP is rejected by perimeter middleware
    probe = client.get(
        "/api/v1/events/stats/summary",
        headers={
            "X-Forwarded-For": target_ip,
            "Authorization": f"Bearer {token}"
        }
    )
    assert probe.status_code == 403
    assert probe.json()["code"] == "SECURITY_QUARANTINE"

    # 3. Whitelisted path /health passes even from quarantined IP
    health_probe = client.get(
        "/health",
        headers={"X-Forwarded-For": target_ip}
    )
    assert health_probe.status_code == 200

    # 4. Unblock the IP
    unblock = client.delete(
        f"/api/v1/ips/unblock/{target_ip}",
        headers={"Authorization": f"Bearer {token}"}
    )
    assert unblock.status_code == 200

    # 5. Request now passes cleanly through
    clean_probe = client.get(
        "/api/v1/events/stats/summary",
        headers={
            "X-Forwarded-For": target_ip,
            "Authorization": f"Bearer {token}"
        }
    )
    assert clean_probe.status_code == 200

def test_an_address_can_be_unblocked_in_any_spelling():
    """IPv6 can be written in several ways; the block and the release must mean the same address."""
    headers = {"Authorization": f"Bearer {get_analyst_token()}"}
    part = f"0{uuid.uuid4().hex[:3]}"
    long, short = f"2001:0DB8:0078::{part}", str(ipaddress.ip_address(f"2001:db8:78::{part}"))
    for block_as, release_as in ((long, short), (short, long)):
        res = client.post("/api/v1/ips/block", headers=headers, json={"ip_address": block_as, "reason": "spelling test", "expires_in_hours": 1})
        assert (res.status_code, res.json()["ip_address"]) == (201, short)
        assert client.get("/api/v1/auth/me", headers={**headers, "X-Forwarded-For": release_as}).status_code == 403
        assert client.delete(f"/api/v1/ips/unblock/{release_as}", headers=headers).status_code == 200
        assert client.get("/api/v1/auth/me", headers={**headers, "X-Forwarded-For": block_as}).status_code == 200


def test_ips_rbac_enforcement():
    """Ensures non-analyst/non-admin users cannot manage firewall rules."""
    customer_token = get_customer_token()
    res = client.post(
        "/api/v1/ips/block",
        headers={"Authorization": f"Bearer {customer_token}"},
        json={"ip_address": "10.10.10.10", "reason": "Unauthorized attempt"}
    )
    assert res.status_code == 403

