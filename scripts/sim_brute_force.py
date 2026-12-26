import time
import requests

from ingest_token import ingest_headers

BASE_URL = "http://127.0.0.1:8000/api/v1"

def run_brute_force_attack():
    print("\n" + "="*60)
    print(" [!] EXECUTING SCENARIO A: Brute Force Authentication Attack")
    print("="*60)

    target_user = "demo_user"
    passwords = ["123456", "password", "admin", "welcome1", "bank123", "secret99"]

    for idx, pwd in enumerate(passwords, start=1):
        print(f"[*] Attempt {idx}/{len(passwords)}: Trying password '{pwd}' for user '{target_user}'...")
        res = requests.post(
            f"{BASE_URL}/auth/login",
            json={"username": target_user, "password": pwd}
        )
        print(f"    --> Auth API Response HTTP {res.status_code}")

        # Also emit normalized security event
        event = requests.post(
            f"{BASE_URL}/events", headers=ingest_headers(),
            json={
                "source": "web",
                "event_type": "login_failed",
                "username": target_user,
                "source_ip": "192.168.1.180",
                "resource": "/api/v1/auth/login",
                "severity": "medium",
                "metadata": {"attempt_index": idx, "failure_reason": "bad_password"}
            }
        )
        time.sleep(0.2)

    print("\n[+] Attack simulation finished. Verifying detection and incident creation...")
    login_res = requests.post(f"{BASE_URL}/auth/login", json={"username": "analyst", "password": "AnalystPass123!"})
    token = login_res.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    detections = requests.get(f"{BASE_URL}/detections?rule_name=BRUTE_FORCE_SUSPECTED", headers=headers).json()
    print(f"[+] Total BRUTE_FORCE_SUSPECTED detections found: {len(detections)}")

    incidents = requests.get(f"{BASE_URL}/incidents?status=NEW", headers=headers).json()
    print(f"[+] Active NEW incidents in triage queue: {len(incidents)}")
    if incidents:
        print(f"    --> Latest Incident: #{incidents[0]['incident_number']} | Title: {incidents[0]['title']}")
    return event.ok and event.json()["detections_triggered"] > 0

if __name__ == "__main__":
    run_brute_force_attack()

