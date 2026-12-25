# OWNER: Shared constants (primary owner: Ahsan - Backend, access control & encryption)
# PURPOSE: the numeric security labels and allowed enum values used by the access rules.
# Levels are ordered: a higher number means more sensitive (clearance/classification) or
# more trusted (integrity).

# Confidentiality scale: PUBLIC=0, INTERNAL=1, CONFIDENTIAL=2, SECRET=3
CLEARANCE = {"PUBLIC": 0, "INTERNAL": 1, "CONFIDENTIAL": 2, "SECRET": 3}

# Integrity scale: LOW=0, MEDIUM=1, HIGH=2
INTEGRITY = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}

# Account roles. 'officer' is provisioned out of band (demo/seed.py) and can declassify.
ROLES = ("user", "admin", "officer")

# Item types stored in the items table.
ITEM_TYPES = ("document", "secret")

# Display names for templates and the API.
CLEARANCE_NAMES = {value: name.title() for name, value in CLEARANCE.items()}
INTEGRITY_NAMES = {value: name.title() for name, value in INTEGRITY.items()}
