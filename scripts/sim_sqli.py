import requests

from ingest_token import ingest_headers

BASE_URL = "http://127.0.0.1:8000/api/v1"

def run_sqli_attack():
    print("\n" + "="*60)
    print(" [!] EXECUTING SCENARIO B: SQL Injection Probe")
    print("="*60)

    sqli_payloads = [
        "/api/v1/accounts?search=' OR '1'='1",
        "/api/v1/users?id=1; SELECT * FROM accounts--",
        "/api/v1/banking/transfers?ref=' UNION SELECT NULL, username, hashed_password FROM users--"
    ]

    detected = True
    for payload in sqli_payloads:
        print(f"[*] Sending probe: {payload}")
        res = requests.post(
            f"{BASE_URL}/events", headers=ingest_headers(),
            json={
                "source": "web",
                "event_type": "sql_syntax_anomaly",
                "username": "attacker",
                "source_ip": "45.33.32.156",
                "resource": payload,
                "severity": "high",
                "metadata": {"user_agent": "sqlmap/1.7#stable", "flagged_pattern": payload}
            }
        )
        print(f"    --> Event Ingested: ID={res.json().get('event_id')}")
        detected = detected and res.ok and res.json()["detections_triggered"] > 0

    login_res = requests.post(f"{BASE_URL}/auth/login", json={"username": "analyst", "password": "AnalystPass123!"})
    headers = {"Authorization": f"Bearer {login_res.json()['access_token']}"}

    detections = requests.get(f"{BASE_URL}/detections?rule_name=SQL_INJECTION_INDICATOR", headers=headers).json()
    print(f"\n[+] Total SQL_INJECTION_INDICATOR detections: {len(detections)}")
    return detected

if __name__ == "__main__":
    run_sqli_attack()

