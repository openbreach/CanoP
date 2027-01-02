# expect: none
# scope: intra
import shlex
import os
payload = shlex.quote(input())
os.system(payload)
