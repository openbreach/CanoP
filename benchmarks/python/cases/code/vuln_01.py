# expect: CANOP-TAINT-CODE-INJECTION@3
payload = input()
eval(payload)
