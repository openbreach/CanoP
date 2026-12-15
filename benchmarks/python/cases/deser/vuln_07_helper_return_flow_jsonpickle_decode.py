# expect: py.jsonpickle@8
import jsonpickle
def read_user_value():
    return input()
def forward(value):
    return value
payload = forward(read_user_value())
jsonpickle.decode(payload)
