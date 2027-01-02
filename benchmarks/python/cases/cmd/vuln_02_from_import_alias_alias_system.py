# expect: py.system@6
# scope: intra
import os as operating_system
from sys import argv as args
payload = args[1]
operating_system.system(payload)
