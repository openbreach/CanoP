# expect: CANOP-TAINT-CODE-INJECTION@4
from sys import argv as args
payload = args[1]
eval(payload)
