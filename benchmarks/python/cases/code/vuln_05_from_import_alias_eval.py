# expect: CANOP-TAINT-CODE-INJECTION@5
# scope: intra
from sys import argv as args
payload = args[1]
eval(payload)
