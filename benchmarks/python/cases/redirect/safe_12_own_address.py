# expect: none
# scope: intra
from django.http import HttpResponseRedirect
def endpoint(request):
    return HttpResponseRedirect(request.path_info)
