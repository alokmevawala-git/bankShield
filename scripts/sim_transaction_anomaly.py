import time
import requests

from ingest_token import ingest_headers

BASE_URL = "http://127.0.0.1:8000/api/v1"

def run_transaction_anomaly():
    print("\n" + "="*60)
    print(" [!] EXECUTING SCENARIO D: Transaction Anomaly & Fraud Pattern")
    print("="*60)

    # 1. High Value Single Transfer ($35,000)
    print("[*] Submitting abnormal $35,000.00 wire transfer...")
    transfer = requests.post(
        f"{BASE_URL}/events", headers=ingest_headers(),
        json={
            "source": "api",
            "event_type": "funds_transferred",
            "username": "demo_user",
            "source_ip": "192.168.1.15",
            "resource": "/api/v1/banking/transfer",
            "severity": "info",
            "metadata": {"amount": 35000.00, "source_account": "ACCT-9874561230", "dest_account": "ACCT-OFFSHORE-09"}
        }
    )

    # 2. Rapid Velocity Burst (4 transfers within 10 seconds)
    print("[*] Submitting rapid burst of 4 consecutive $4,000 transfers...")
    for i in range(4):
        burst = requests.post(
            f"{BASE_URL}/events", headers=ingest_headers(),
            json={
                "source": "api",
                "event_type": "funds_transferred",
                "username": "demo_user",
                "source_ip": "192.168.1.15",
                "resource": "/api/v1/banking/transfer",
                "severity": "low",
                "metadata": {"amount": 4000.00, "source_account": "ACCT-9874561230", "dest_account": f"ACCT-TEMP-00{i}"}
            }
        )
        time.sleep(0.1)

    login_res = requests.post(f"{BASE_URL}/auth/login", json={"username": "analyst", "password": "AnalystPass123!"})
    headers = {"Authorization": f"Bearer {login_res.json()['access_token']}"}

    detections = requests.get(f"{BASE_URL}/detections?severity=medium", headers=headers).json()
    print(f"\n[+] Total transaction anomaly detections found: {len(detections)}")
    return all(r.ok and r.json()["detections_triggered"] > 0 for r in (transfer, burst))

if __name__ == "__main__":
    run_transaction_anomaly()

