# 10 - Technical Interview Preparation & Resume Guide

## 1. Resume Project Description

Copy and adapt this concise, impact-oriented summary for your resume and portfolio:

### Bullet-Point Version
* **BankShield — Cybersecurity Monitoring, Detection, Risk & Incident Response Platform**
  * Developed a localized security operations platform using **Python (FastAPI)**, **PostgreSQL**, and **React** to ingest, detect, and triage application security threats.
  * Architected a deterministic rule-based **Detection Engine** and an explainable **Risk Scoring Algorithm** (0–100 scale) accounting for event severity, asset criticality, user privilege, and occurrence frequency.
  * Built an end-to-end **Incident Response Lifecycle** (`NEW` $\rightarrow$ `CLOSED`) with a tamper-evident audit trail (hash chain and signed digests), strict role-based access control (RBAC), and SOC-style analyst dashboards.
  * Executed controlled offensive simulations (brute force attacks, SQL injection heuristics, administrative privilege escalation) and collected forensic evidence packages mapped to **NIST CSF** and **PCI-DSS** controls.

### Paragraph Summary Version
> *"Built a lightweight banking-security platform using Python/FastAPI, PostgreSQL and React to collect security events, detect brute-force and suspicious-activity patterns, calculate explainable risk scores, generate incidents and maintain auditable response workflows. Implemented role-based access control, security audit logging, controlled security testing and a SOC-style dashboard."*

---

## 2. Professional Git Commit Sequence

Maintain clean git hygiene. Follow this 11-step commit timeline to show structured engineering discipline:

1. `01 - Initialize BankShield project and base directory structure`
2. `02 - Add PostgreSQL relational schemas and SQLAlchemy models`
3. `03 - Implement JWT authentication and RBAC route dependencies`
4. `04 - Add normalized security event ingestion endpoints and schemas`
5. `05 - Build rule-based detection engine for threat pattern analysis`
6. `06 - Implement explainable risk scoring algorithm`
7. `07 - Add incident lifecycle management state machine`
8. `08 - Implement audit logging and security event hooks`
9. `09 - Scaffold and integrate React SOC analyst dashboard`
10. `10 - Add automated pytest test suite and attack simulation scripts`
11. `11 - Add comprehensive system documentation, architecture diagrams, and scenario evidence`

---

## 3. The 17 Essential Technical Interview Questions & Answers

### Q1: Why did you choose FastAPI?
**Answer**: FastAPI provides native asynchronous request processing, automatic OpenAPI (Swagger) documentation generation, and high-performance data validation via Pydantic. For security telemetry where events must be ingested rapidly without blocking, FastAPI provides minimal overhead while maintaining strong type safety.

### Q2: Why PostgreSQL instead of a NoSQL database?
**Answer**: Security events, incidents, and audit logs require strict referential integrity, ACID compliance, and robust relational queries (e.g., joining events to detections to incidents to users). PostgreSQL also offers `JSONB` data types, combining relational integrity for core entities with unstructured flexibility for dynamic event metadata.

### Q3: Why did you use a Python virtual environment?
**Answer**: A virtual environment (`venv`) isolates dependencies from the system-wide Python environment, preventing package conflicts, ensuring deterministic builds, and enabling reproducible environments via `requirements.txt`.

### Q4: Why did you avoid Docker for this version?
**Answer**: To keep system resource overhead minimal on a local student laptop. Running multiple containers inside a VM consumes significant RAM and CPU. Running native systemd services (PostgreSQL) and lightweight virtual environments achieves full isolation without containerization overhead.

### Q5: How does your detection engine work?
**Answer**: Ingested events pass through deterministic heuristic rules. Some rules inspect single events (e.g., regex matching for SQL metacharacters), while others evaluate sliding time windows (e.g., querying the database for $\ge 5$ failed logins within 120 seconds). When a condition matches, a `Detection` object is instantiated and passed to the risk engine.

### Q6: How do you distinguish an event from a detection?
**Answer**: A **Security Event** is raw, neutral telemetry recording that an action occurred (e.g., "User X entered an incorrect password"). A **Detection** is a security judgment stating that an event or cluster of events violated a policy or indicated malicious activity (e.g., "5 failed logins detected — brute force pattern identified").

### Q7: How is the risk score calculated?
**Answer**: It uses an additive, explainable formula:
$$\text{Score} = \min(100, \text{Severity} + \text{Confidence} + \text{Criticality} + \text{Privilege} + \text{Repetition})$$
Each component contributes points up to its defined maximum, producing an explainable 0–100 score mapped to Low, Medium, High, or Critical.

### Q8: How would you reduce false positives?
**Answer**: 
1. Tune thresholds based on empirical baseline telemetry.
2. Incorporate user behavior baselines (e.g., allowing slight threshold increases for users with historical typos).
3. Introduce confidence weighting rather than treating every pattern match as a confirmed threat.
4. Implement alert grouping to avoid alert fatigue.

### Q9: How does RBAC protect the application?
**Answer**: RBAC enforces the Principle of Least Privilege. FastAPI dependencies inspect the claims in the caller's JWT before executing handler code. Analysts cannot close incidents or alter user roles; managers cannot alter detection configurations; administrators cannot bypass audit logging.

### Q10: Why are audit logs important?
**Answer**: Audit logs provide accountability and help reconstruct what happened. In the event of a breach or insider threat, they show who performed an action, what system state was altered, when it occurred, and what the source IP was.

### Q11: How would you prevent an analyst from tampering with logs?
**Answer**:
1. In the database, revoke `UPDATE` and `DELETE` privileges on the `audit_logs` table from application users.
2. Ship logs in real time to external append-only storage (such as a WORM bucket or centralized syslog server).
3. Implement cryptographic hash chaining (storing the SHA-256 hash of the previous log entry in each new entry), and sign the latest hash outside the database. BankShield does this one; steps 1 and 2 are not built.

### Q12: What happens after a high-risk detection?
**Answer**:
1. The detection engine flags the pattern and calculates a score $\ge 60$.
2. An `Incident` is automatically generated with status `NEW`.
3. The React SOC dashboard displays a high-priority alert badge.
4. The incident enters the triage pipeline for analyst investigation, containment, and management sign-off.

### Q13: How would this architecture scale in a real bank?
**Answer**:
1. Replace synchronous ingestion with a distributed message queue (e.g., Apache Kafka / RabbitMQ).
2. Use Redis for low-latency sliding window counters.
3. Partition database tables by timestamp and archive historical events into a cold data lake.
4. Run multiple stateless FastAPI backend worker nodes behind a load balancer.

### Q14: How would you integrate a SIEM?
**Answer**: BankShield's event ingestion and audit log services can output standardized CEF (Common Event Format) or Syslog (RFC 5424) streams to an external forwarder (such as Fluentbit, Logstash, or Wazuh-agent) which pushes directly to Splunk, Microsoft Sentinel, or Elastic SIEM.

### Q15: How would you protect the API?
**Answer**:
1. Enforce HTTPS/TLS encryption for all in-transit traffic.
2. Implement IP-based and token-based rate limiting (e.g., `slowapi`).
3. Set strict CORS policies.
4. Enforce Pydantic input sanitization and parameterized SQL queries to prevent injection attacks.

### Q16: How would you handle secrets in production?
**Answer**: Secrets would never reside in code or `.env` files. In production, utilize dedicated secret management services such as HashiCorp Vault, AWS Secrets Manager, or GCP Secret Manager, injecting secrets dynamically as ephemeral environment variables into execution environments.

### Q17: What security controls does your project demonstrate?
**Answer**:
* **NIST CSF 2.0**: `DE.AE` (Adverse Event Analysis), `PR.AA` (Identity Management, Authentication, and Access Control), `RS.MA` (Incident Management).
* **PCI DSS v4.0.1**: parts of Requirements 8 (login), 10 (logging) and 11.5.1 (intrusion detection). Which parts are missing is in `docs/13-compliance-mapping.md`; say so when asked.
* **CIS Controls**: Control 6 (Access Control Management), Control 8 (Audit Log Management).

