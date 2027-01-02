# expect: py.open@5
# scope: intra
from django.http import HttpResponse
def download(request, name):
    with open('files/' + name) as file:
        return HttpResponse(file.read(), content_type='text/plain')
