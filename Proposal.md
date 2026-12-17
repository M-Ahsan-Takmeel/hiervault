PROJECT PROPOSAL
HierVault: Priority-Based Secure Vault for Organizations and Government
1. Use Case
Organizations and government departments must store highly sensitive items: credentials, API keys, cryptographic secrets, classified memos and official records. In practice these sit on shared drives, in email or in basic password managers. The result is leaked secrets, lower-clearance staff reading material above their level, tampered documents, and no proof of who accessed what. Many systems also enforce access only in the user interface, so a user who edits a web address or request can bypass it.
HierVault is a web-based vault where every user has a clearance level and a department, and every item has a sensitivity level, an owning department and usage rules. The server checks all of these before granting access and records every attempt in a tamper-evident log.
2. Core Features
Hierarchical model: organization, departments/units, and user clearance levels (Public, Internal, Confidential, Secret). Works for a company or a government body (only naming differs).
Two item types: Secrets (credentials, keys) and Documents (memos, reports), both stored encrypted with a classification and an owning department.
Access control engine: evaluates clearance, department membership (need-to-know), sensitivity label, integrity level, and optional expiry window, view cap or revocation. Combines Bell-LaPadula (confidentiality) with a lightweight Biba rule (integrity).
Controlled exceptions: declassification only by a designated officer; admins manage users but cannot read items above their own clearance.
Tamper-evident audit log: every login, view, denied attempt, download, modification and admin action, hash-chained, with a verification page.
Admin console: manage users, clearances and departments, and review audit trails.

3. Security Goals (CIA Triad)
Confidentiality: only users meeting clearance and department rules can retrieve an item; all items are encrypted at rest (AES-256-GCM).
Integrity: authenticated encryption detects modified or swapped items; a Biba "no write-up" rule stops low-integrity users from modifying high-integrity items; the audit log is protected by a hash chain; server-side validation of all input.
Availability (supporting): rate limiting and account lockout against brute force and request flooding.
4. Chosen OWASP Top 10 Items (2021 edition) and Mapping
Security measure
CIA goal
OWASP Top 10 (2021) item
Clearance + department + sensitivity checks on every request; no self-promotion
Confidentiality
A01 Broken Access Control
Biba integrity rule: users cannot modify items above their integrity level
Integrity
A01 Broken Access Control; A08 Software and Data Integrity Failures
Envelope encryption: per-item AES-256-GCM key wrapped by a master key
Confidentiality, Integrity
A02 Cryptographic Failures; A08 Software and Data Integrity Failures
Parameterized queries and server-side input validation
Integrity, Confidentiality
A03 Injection
bcrypt/Argon2 hashing, lockout after 5 failures, rate limiting, secure session cookies
Confidentiality, Availability
A07 Identification and Authentication Failures
Hash-chained, append-only audit log with verification
Integrity
A09 Security Logging and Monitoring Failures

5. Design Details
Access model. HierVault combines the Bell-LaPadula confidentiality model (with department compartments) and a lightweight Biba integrity model. Users and items have two separate scales: a clearance/classification level (confidentiality) and an integrity level. The server evaluates these rules on every request, in this order, and the first failing rule denies access and logs the reason:
Rule
How it is enforced
Authenticated session
Valid, unexpired, server-side session; otherwise denied.
No read-up
user clearance must be greater than or equal to item classification.
Need-to-know
user must belong to the item's department (or hold an explicit grant).
Item policies
not revoked, not past expiry, view count below cap (decremented in one atomic database transaction to avoid race conditions).
No write-down (Bell-LaPadula)
a user cannot save content into an item below their own clearance; declassification only by a designated officer, always logged.
No write-up (Biba)
a user can modify an item only if their integrity level is greater than or equal to the item's integrity level; denied attempts are logged.
No privilege self-promotion
users cannot change their own clearance or department; promotions are capped at the granter's level and logged.

Cryptography and key management. Each item gets its own random AES-256-GCM data key. The data key is wrapped (encrypted) by a master key held outside the database (environment variable). The item ID and classification are bound to the ciphertext as GCM associated data, so moving ciphertext to another item or changing its label makes decryption fail. Known limitation: anyone holding the master key can decrypt; a hardware security module or external key service would be the production answer.
Audit log. Each entry stores who, what, when, result and the hash of the previous entry. Deleting or editing any entry breaks every later hash, and a verification page reports the first broken link. The log is append-only at application level.
6. Threat Overview (full STRIDE analysis to follow)
Assets: passwords, session tokens, item contents, item and user metadata, audit log.
Attackers: outsider with no account; low-clearance insider; malicious or compromised admin; database or backup leak.
Main threats: URL/ID tampering (IDOR), SQL injection, password guessing, session theft, ciphertext tampering or swapping, log editing, privilege escalation, low-integrity user altering an official record.
7. Before and After Demonstration Plan
A single SECURE_MODE setting runs the same application in a vulnerable mode and then in a protected mode. For each weakness we show the attack working first, then blocked.
Weakness (before)
Attack shown
Defence (after)
Broken access control
Low-clearance user opens a Secret item by changing the item ID in the URL
Server checks clearance and department; request denied and logged
Plaintext storage
Database file opened and secrets read directly
Only AES-256-GCM ciphertext visible; edited ciphertext fails to decrypt
SQL injection
Crafted input in search or login returns or bypasses data
Parameterized queries and validation reject it
Brute force login
Unlimited password guesses succeed eventually
Lockout after 5 failures and rate limiting
Editable audit log
Row deleted to hide access
Verification page shows the broken hash chain
No integrity rule
Low-integrity user edits a high-integrity directive
Biba no-write-up check blocks the edit and logs it

