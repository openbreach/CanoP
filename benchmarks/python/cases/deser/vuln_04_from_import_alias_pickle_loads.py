# expect: py.pickle@5
import pickle
from sys import argv as args
payload = args[1]
pickle.loads(payload)
