# expect: CANOP-TAINT-CODE-INJECTION@4
# scope: intra
payload = input()
eval(payload)
