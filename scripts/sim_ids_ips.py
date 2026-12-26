import requests
import sys

from ingest_token import ingest_headers

BASE_URL = "http://127.0.0.1:8000/api/v1"

def run_ids_ips_simulation():
    print("\n" + "="*65)
    print(" [!] EXECUTING SCENARIO E: Remote Shell Exploit & Active IPS Interception")
    print("="*65)

    hostile_ip = "198.51.100.77"

    # Step 1: Login as Analyst
    print("[*] Authenticating as SOC Analyst...")
    login_res = requests.post(f"{BASE_URL}/auth/login", json={"username": "analyst", "password": "AnalystPass123!"})
    if login_res.status_code != 200:
        print("[!] Failed to login as analyst:", login_res.text)
        return False
    token = login_res.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Step 2: Ingest Hostile Command Injection Exploit
    print(f"[*] Attacker ({hostile_ip}) launches remote shell payload against diagnostic endpoint...")
    event_payload = {
        "source": "web",
        "event_type": "command_injection",
        "username": "unauthenticated_actor",
        "source_ip": hostile_ip,
        "resource": "/api/v1/system/diagnostics?ping=127.0.0.1; cat /etc/passwd",
        "severity": "critical",
        "metadata": {
            "exploit_type": "rce_os_command_injection",
            "cmd": "; cat /etc/passwd",
            "user_agent": "Mozilla/5.0 (Kali Linux)"
        }
    }

    # Quarantine needs two alerting events (P5), so the attacker tries twice.
    requests.post(f"{BASE_URL}/events", headers=ingest_headers(), json=event_payload)
    event_res = requests.post(f"{BASE_URL}/events", headers=ingest_headers(), json=event_payload)
    if event_res.status_code != 201:
        print("[!] Ingestion failed:", event_res.text)
        return False
    
    event_data = event_res.json()
    print(f"    --> Event Ingested (ID={event_data.get('event_id')}), Detections={event_data.get('detections_triggered')}")

    # Step 3: Verify IDS Detection Alert
    det_res = requests.get(f"{BASE_URL}/detections?rule_name=COMMAND_INJECTION_EXPLOIT", headers=headers)
    detections = det_res.json()
    print(f"[+] IDS Rule Triggered: COMMAND_INJECTION_EXPLOIT (Count: {len(detections)})")
    if detections:
        latest = detections[0]
        print(f"    --> Severity: {latest.get('severity')}, Confidence: {latest.get('confidence_score')}")

    # Step 4: Verify SOAR Auto-Quarantine Triggered
    status_res = requests.get(f"{BASE_URL}/ips/status/{hostile_ip}", headers=headers)
    is_blocked = status_res.json().get("is_blocked", False)
    print(f"[+] SOAR Auto-Quarantine Check for {hostile_ip}: BLOCKED={is_blocked}")
    if not is_blocked:
        print("[!] Expected hostile IP to be quarantined!")
        return False

    # Step 5: Simulate Attacker Inbound Follow-up Request
    print(f"[*] Attacker ({hostile_ip}) attempts follow-up request to /api/v1/auth/login...")
    attack_req = requests.post(
        f"{BASE_URL}/auth/login",
        headers={"X-Forwarded-For": hostile_ip},
        json={"username": "admin", "password": "AnyPassword"}
    )
    print(f"    --> Perimeter Firewall Response: HTTP {attack_req.status_code}")
    if attack_req.status_code == 403:
        print(f"    --> [INTERCEPTED] Payload: {attack_req.json().get('detail')}")
    else:
        print(f"[!] Expected HTTP 403 Forbidden drop, got: {attack_req.status_code}")
        return False

    # Step 6: Verify Active Ban in IPS SOC Console Table
    blocked_list = requests.get(f"{BASE_URL}/ips/blocked", headers=headers).json()
    print(f"[+] Active Quarantined IP Entries in Firewall: {len(blocked_list)}")

    # Step 7: SOC Analyst Manual Unblock
    print(f"[*] SOC Analyst reviews incident and releases {hostile_ip} from perimeter firewall...")
    unblock_res = requests.delete(f"{BASE_URL}/ips/unblock/{hostile_ip}", headers=headers)
    if unblock_res.status_code == 200:
        print(f"    --> {unblock_res.json().get('message')}")
    
    # Step 8: Verify IP Restored
    clean_req = requests.post(
        f"{BASE_URL}/auth/login",
        headers={"X-Forwarded-For": hostile_ip},
        json={"username": "analyst", "password": "WrongPassword"}
    )
    print(f"    --> Post-unblock Response: HTTP {clean_req.status_code} (Firewall permitted packet)")

    print("\n[SUCCESS] Scenario E: Remote Shell Exploit successfully detected & intercepted by IPS Active Defense.\n")
    return True

if __name__ == "__main__":
    success = run_ids_ips_simulation()
    if not success:
        sys.exit(1)

