# expect: CANOP-TAINT-CODE-INJECTION@5
# scope: intra
from sys import stdin as stream
payload = stream.read()
exec(payload)
