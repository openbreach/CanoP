# expect: none
# scope: intra
import pickle
data = pickle.dumps({'name': input()})
pickle.loads(b'fixed')
