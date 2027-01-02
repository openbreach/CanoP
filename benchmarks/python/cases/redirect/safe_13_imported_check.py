# expect: none
# scope: intra
from django.http import HttpResponseRedirect
from app.urls import is_safe_redirect
def endpoint(request):
    target = request.GET['next']
    if is_safe_redirect(target):
        return HttpResponseRedirect(target)
