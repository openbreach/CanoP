# expect: CANOP-TAINT-CODE-INJECTION@4
from sys import stdin as stream
payload = stream.read()
exec(payload)
