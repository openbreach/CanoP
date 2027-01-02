# helper
from django.utils.http import url_has_allowed_host_and_scheme
class ReturnUrlMixin:
    def get_return_url(self, request):
        url = request.GET.get("return_url")
        if url_has_allowed_host_and_scheme(url, allowed_hosts=None):
            return url
        return "/"
