# expect: flask.redirect@5
from flask import redirect
def view(request):
    payload = request.GET.get('q')
    redirect(payload)
