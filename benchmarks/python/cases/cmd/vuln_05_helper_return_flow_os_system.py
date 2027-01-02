# expect: CANOP-TAINT-COMMAND-INJECTION@9
# scope: inter-function
import os
def read_user_value():
    return input()
def forward(value):
    return value
payload = forward(read_user_value())
os.system(payload)
