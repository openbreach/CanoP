# expect: CANOP-TAINT-CODE-INJECTION@5
# scope: intra
def view(request):
    payload = request.GET.get('q')
    exec(payload)
