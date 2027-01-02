# expect: CANOP-TAINT-CODE-INJECTION@5
# scope: intra
import sys as runtime
payload = runtime.argv[1]
exec(payload)
