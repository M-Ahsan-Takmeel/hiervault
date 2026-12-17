# OWNER: Shared
# Clearance levels: PUBLIC=0, INTERNAL=1, CONFIDENTIAL=2, SECRET=3
CLEARANCE = {'PUBLIC':0,'INTERNAL':1,'CONFIDENTIAL':2,'SECRET':3}
# Integrity levels (define: LOW=0, MEDIUM=1, HIGH=2)
INTEGRITY = {'LOW':0,'MEDIUM':1,'HIGH':2}
# Roles (docs/interfaces.md "Shared constants")
ROLES = ('user', 'admin', 'officer')
# Item types (schema.sql: 'secret' | 'document')
ITEM_TYPES = ('document', 'secret')

CLEARANCE_NAMES = {v: k.title() for k, v in CLEARANCE.items()}
INTEGRITY_NAMES = {v: k.title() for k, v in INTEGRITY.items()}
