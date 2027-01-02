# expect: py.pickle@6
# scope: intra
import pickle
from sys import argv as args
payload = args[1]
pickle.loads(payload)
