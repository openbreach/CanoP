# expect: mako.template@6
# scope: inter-function
from mako.template import Template
def render(text):
    return Template(text).render()
render(input())
