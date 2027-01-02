# expect: none
# scope: intra
from shlex import quote as quote_arg
import os
payload = quote_arg(input())
os.system(payload)
