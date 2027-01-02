# expect: django.http_response_redirect@5
# scope: intra
from django.http import HttpResponseRedirect
def endpoint(request):
    return HttpResponseRedirect(request.GET['next'])
