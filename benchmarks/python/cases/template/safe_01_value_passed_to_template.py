# expect: none
# scope: intra
from jinja2 import Template
Template('Hello {{ name }}').render(name=input())
