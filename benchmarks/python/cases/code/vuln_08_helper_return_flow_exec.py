# expect: CANOP-TAINT-CODE-INJECTION@8
# scope: inter-function
def read_user_value():
    return input()
def forward(value):
    return value
payload = forward(read_user_value())
exec(payload)
