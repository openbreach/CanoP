# expect: CANOP-TAINT-COMMAND-INJECTION@6
# scope: intra
from os import system as run_command
from sys import stdin as stream
payload = stream.read()
run_command(payload)
