from sqlalchemy import Column, Integer, String, Numeric, DateTime, ForeignKey
from sqlalchemy.sql import func
from sqlalchemy.orm import relationship
from app.core.database import Base

class Account(Base):
    __tablename__ = "accounts"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    account_number = Column(String(32), unique=True, index=True, nullable=False)
    balance = Column(Numeric(15, 2), default=0.00, nullable=False)
    account_type = Column(String(20), default="checking")  # checking, savings
    status = Column(String(20), default="active")          # active, frozen, closed
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    user = relationship("User")

class Transaction(Base):
    __tablename__ = "transactions"

    id = Column(Integer, primary_key=True, index=True)
    source_account_id = Column(Integer, ForeignKey("accounts.id"), nullable=False)
    destination_account_id = Column(String(32), nullable=False)
    amount = Column(Numeric(15, 2), nullable=False)
    transaction_type = Column(String(20), nullable=False)  # transfer, withdrawal, deposit
    status = Column(String(20), default="completed")       # completed, flagged, rejected
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True)

    source_account = relationship("Account")

