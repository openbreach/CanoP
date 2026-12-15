# expect: py.open@4
def view(request):
    payload = request.GET.get('q')
    open(payload)
