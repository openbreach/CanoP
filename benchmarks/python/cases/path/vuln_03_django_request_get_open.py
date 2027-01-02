# expect: py.open@5
# scope: intra
def view(request):
    payload = request.GET.get('q')
    open(payload)
