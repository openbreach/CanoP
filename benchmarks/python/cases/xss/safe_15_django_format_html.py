# expect: none
# scope: intra
from django.http import HttpResponse
from django.utils.html import format_html
def endpoint(request):
    return HttpResponse(format_html('<b>{}</b>', request.GET['name']))
