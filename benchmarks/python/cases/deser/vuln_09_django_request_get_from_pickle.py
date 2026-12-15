# expect: py.pickle@5
from pickle import loads as decode
def view(request):
    payload = request.GET.get('q')
    decode(payload)
