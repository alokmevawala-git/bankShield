import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from sim_brute_force import run_brute_force_attack
from sim_sqli import run_sqli_attack
from sim_privilege_abuse import run_privilege_abuse
from sim_transaction_anomaly import run_transaction_anomaly
from sim_ids_ips import run_ids_ips_simulation

def main():
    print("\n" + "#"*65)
    print("### BANKSHIELD COMPLETE SECURITY SIMULATION HARNESS ###")
    print("#"*65)

    try:
        run_brute_force_attack()
        run_sqli_attack()
        run_privilege_abuse()
        run_transaction_anomaly()
        run_ids_ips_simulation()
        print("\n" + "="*65)
        print(" [SUCCESS] All 5 controlled attack scenarios executed and verified.")
        print("="*65 + "\n")
    except Exception as e:
        print(f"\n[!] Simulation error: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()

