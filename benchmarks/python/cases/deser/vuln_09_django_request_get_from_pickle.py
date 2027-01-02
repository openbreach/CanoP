# expect: py.pickle@6
# scope: intra
from pickle import loads as decode
def view(request):
    payload = request.GET.get('q')
    decode(payload)
