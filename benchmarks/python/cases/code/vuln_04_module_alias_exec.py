# expect: CANOP-TAINT-CODE-INJECTION@4
import sys as runtime
payload = runtime.argv[1]
exec(payload)
