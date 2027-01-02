# helper
def next_page(url):
    return url if url in {"/", "/home"} else "/"
