# expect: flask.redirect@6
# scope: intra
from flask import redirect
def view(request):
    payload = request.GET.get('q')
    redirect(payload)
