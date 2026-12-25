"""Create the tables and fake data.  python -m demobank.seed [--reset]

Usernames and account numbers match the event-level lab roster (cust001 / ACC-100000 ...), so live and event-level
results can be compared. All people, balances and passwords are invented.
"""
import argparse
import random
from datetime import datetime, timedelta, timezone

import bcrypt
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from demobank.config import Settings
from demobank.models import BankAccount, BankTransaction, BankUser, Base

N_CUSTOMERS = 60
MULE_ACCOUNT = "ACC-MULE-4400"  # same mule account as lab campaign C4
WEAK_PASSWORDS = ["password123", "welcome1", "bank2026", "qwerty123"]  # weak on purpose: brute-force and spraying targets
FIRST = ["Asha", "Ben", "Carla", "Dev", "Elif", "Femi", "Grace", "Hugo", "Isha", "Jon"]
LAST = ["Rao", "Smith", "Lopez", "Khan", "Meyer", "Okoye"]
DESCRIPTIONS = ["Salary", "Rent", "Groceries", "Electricity bill", "Card payment", "Cash withdrawal"]


def _hash(password):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=6)).decode()  # low cost: throwaway demo data


def seed(engine, reset=False, rng_seed=1):
    """Returns the number of users. Does nothing to existing data unless reset is set."""
    if reset:
        Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        existing = db.scalar(select(func.count()).select_from(BankUser))
        if existing:
            return existing
        rng = random.Random(rng_seed)
        hashes = [_hash(p) for p in WEAK_PASSWORDS]
        start = datetime(2026, 1, 1, 9, tzinfo=timezone.utc)
        for i in range(N_CUSTOMERS):
            user = BankUser(username=f"cust{i + 1:03d}", full_name=f"{FIRST[i % 10]} {LAST[i % 6]}",
                            email=f"cust{i + 1:03d}@example.com", password_hash=hashes[i % len(hashes)])
            db.add(user)
            db.flush()
            acc = BankAccount(account_number=f"ACC-{100000 + i:06d}", user_id=user.id, balance=round(rng.uniform(500, 60000), 2))
            db.add(acc)
            db.flush()
            db.add_all(BankTransaction(account_id=acc.id, counterparty=f"ACC-{rng.randrange(200000, 299999)}",
                                       amount=round(rng.uniform(-900, 900), 2), description=rng.choice(DESCRIPTIONS),
                                       created_at=start + timedelta(hours=rng.randrange(0, 1400))) for _ in range(10))
        for username, name, role, password in (("mule01", "Mule Account", "customer", "mule-demo-1"),
                                               ("bankadmin", "Bank Admin", "admin", "admin-demo-1")):
            user = BankUser(username=username, full_name=name, email=f"{username}@example.com", password_hash=_hash(password), role=role)
            db.add(user)
            db.flush()
            if username == "mule01":
                db.add(BankAccount(account_number=MULE_ACCOUNT, user_id=user.id, balance=0))
        db.commit()
        return db.scalar(select(func.count()).select_from(BankUser))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--reset", action="store_true", help="drop the demo bank tables and reseed")
    a = ap.parse_args()
    n = seed(create_engine(Settings().database_url), a.reset)
    print(f"[+] Demo bank database ready: {n} users.")
