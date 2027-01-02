# expect: CANOP-TAINT-COMMAND-INJECTION@5
# scope: intra
import os

os.system(input())
