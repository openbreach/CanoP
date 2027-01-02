# expect: CANOP-TAINT-COMMAND-INJECTION@6
# scope: intra
from os import system as run_command
def view(request):
    payload = request.GET.get('q')
    run_command(payload)
