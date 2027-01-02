# helper
def next_page(request):
    return request.args.get("next") or "/"
