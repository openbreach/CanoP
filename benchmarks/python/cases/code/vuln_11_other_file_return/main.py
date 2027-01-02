# expect: py.eval@4
# scope: inter-file
from helper import clean
eval(clean(input()))
