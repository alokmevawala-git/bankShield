import requests

from ingest_token import ingest_headers

BASE_URL = "http://127.0.0.1:8000/api/v1"

def run_privilege_abuse():
    print("\n" + "="*60)
    print(" [!] EXECUTING SCENARIO C: Privileged Action & Policy Deviation")
    print("="*60)

    # 1. Login as Analyst (unprivileged for audit trail viewing)
    login_res = requests.post(f"{BASE_URL}/auth/login", json={"username": "analyst", "password": "AnalystPass123!"})
    token = login_res.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # 2. Attempt to read Manager-only audit trail
    print("[*] Analyst user attempting to access restricted endpoint: GET /api/v1/audit...")
    res = requests.get(f"{BASE_URL}/audit", headers=headers)
    print(f"    --> Response HTTP {res.status_code}: {res.json().get('detail')}")

    # 3. Emit security event reflecting policy deviation
    event = requests.post(
        f"{BASE_URL}/events", headers=ingest_headers(),
        json={
            "source": "api",
            "event_type": "unauthorized_access_attempt",
            "username": "analyst",
            "source_ip": "10.0.2.15",
            "resource": "/api/v1/audit",
            "severity": "high",
            "metadata": {"attempted_role": "analyst", "required_roles": ["manager", "administrator"]}
        }
    )

    detections = requests.get(f"{BASE_URL}/detections?rule_name=PRIVILEGED_ACCESS_ABUSE", headers=headers).json()
    print(f"\n[+] Total PRIVILEGED_ACCESS_ABUSE detections: {len(detections)}")
    return event.ok and event.json()["detections_triggered"] > 0

if __name__ == "__main__":
    run_privilege_abuse()

