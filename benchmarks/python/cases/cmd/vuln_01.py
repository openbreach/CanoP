# expect: CANOP-TAINT-COMMAND-INJECTION@4
import os

os.system(input())
