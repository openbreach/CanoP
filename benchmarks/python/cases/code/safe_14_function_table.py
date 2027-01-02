# expect: none
# scope: intra
ACTIONS = {'start': print, 'stop': exit}
action = ACTIONS.get(input())
if action:
    action()
