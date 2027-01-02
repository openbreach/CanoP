# expect: none
# scope: intra
from jinja2 import Environment
environment = Environment(autoescape=True)
environment.from_string('Hello {{ name }}').render(name=input())
