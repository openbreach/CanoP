# expect: CANOP-TAINT-CODE-INJECTION@4
def view(request):
    payload = request.GET.get('q')
    exec(payload)
