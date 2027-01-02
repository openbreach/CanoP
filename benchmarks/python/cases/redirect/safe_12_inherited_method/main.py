# expect: none
# scope: inter-file
from django.shortcuts import redirect
from helper import ReturnUrlMixin
class DeleteView(ReturnUrlMixin):
    def post(self, request):
        return redirect(self.get_return_url(request))
