# expect: none
import shlex
import os
payload = shlex.quote(input())
os.system(payload)
