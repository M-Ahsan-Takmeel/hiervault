# HierVault
Priority-based secure vault (Bell-LaPadula + Biba) with a SECURE_MODE switch for before/after attack demos.

## Setup
    python -m venv venv && source venv/bin/activate   # Windows: venv\Scripts\activate
    pip install -r requirements.txt
    cp .env.example .env        # then set MASTER_KEY and AUDIT_SEED (see file; both are required when SECURE_MODE=1)
    python demo/seed.py         # demo users + items, password Demo@12345 for everyone
    python run.py               # tables are created automatically if the database is new
    pytest                      # 260 tests
    python demo/01_idor.py      # ... up to 07_replay.py: each runs the attack before (SECURE_MODE=0) and after (=1)

## SECURE_MODE
    SECURE_MODE=0  -> intentionally vulnerable (for showing attacks)
    SECURE_MODE=1  -> protected   (1, true, yes and on all count as secure)

See PLAN.md for tasks, owners and the interface contracts between modules.
