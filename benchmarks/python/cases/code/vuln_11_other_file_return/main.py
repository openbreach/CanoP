# expect: CANOP-TAINT-CODE-INJECTION@4
# scope: inter-file
from helper import clean
eval(clean(input()))
