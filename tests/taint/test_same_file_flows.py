"""Same-file data flows that cross functions, objects, and shared state."""

import tempfile
import unittest
from pathlib import Path

from canop.taint.engine import TaintEngine

VULNERABLE = {
    "ctor_then_method": """
class S:
    def __init__(self, v): self.v = v
    def go(self): os.system(self.v)
def h():
    s = S(input())
    s.go()
""",
    "ctor_sink": """
class S:
    def __init__(self, v): os.system(v)
def h(): S(input())
""",
    "instance_method_arg": """
class S:
    def go(self, v): os.system(v)
def h():
    s = S()
    s.go(input())
""",
    "inline_instance": """
class S:
    def go(self, v): os.system(v)
def h(): S().go(input())
""",
    "method_returns_field": """
class S:
    def __init__(self, v): self.v = v
    def get(self): return self.v
def h():
    s = S(input())
    os.system(s.get())
""",
    "self_state_across_methods": """
class S:
    def load(self): self.v = input()
    def go(self): os.system(self.v)
""",
    "setter_then_sink": """
class S:
    def set(self, v): self.v = v
    def go(self): os.system(self.v)
def h():
    s = S()
    s.set(input())
    s.go()
""",
    "inherited": """
class B:
    def go(self, v): os.system(v)
class S(B):
    def h(self): self.go(input())
""",
    "super_call": """
class B:
    def go(self, v): os.system(v)
class S(B):
    def go(self, v): super().go(v)
def h(): S().go(input())
""",
    "self_attr_object": """
class R:
    def go(self, v): os.system(v)
class S:
    def __init__(self): self.r = R()
    def h(self): self.r.go(input())
""",
    "module_global": """
X = input()
def h(): os.system(X)
""",
    "global_stmt": """
X = ''
def a():
    global X
    X = input()
def h(): os.system(X)
""",
    "closure": """
def h():
    v = input()
    def inner(): os.system(v)
    inner()
""",
    "closure_param": """
def outer(v):
    def inner(): os.system(v)
    inner()
def h(): outer(input())
""",
    "lambda": """
def h():
    f = lambda c: os.system(c)
    f(input())
""",
    "lambda_module": """
f = lambda c: os.system(c)
def h(): f(input())
""",
    "func_alias": """
def go(v): os.system(v)
def h():
    f = go
    f(input())
""",
    "mod_alias": """
def go(v): os.system(v)
f = go
def h(): f(input())
""",
    "thread_target": """
import threading
def go(v): os.system(v)
def h(): threading.Thread(target=go, args=(input(),)).start()
""",
    "map_cb": """
def go(v): os.system(v)
def h(): list(map(go, [input()]))
""",
    "partial": """
from functools import partial
def go(a, v): os.system(v)
def h():
    f = partial(go, 1)
    f(input())
""",
    "list_append": """
def h():
    xs = []
    xs.append(input())
    os.system(' '.join(xs))
""",
    "dict_update": """
def h():
    d = {}
    d.update(c=input())
    os.system(d['c'])
""",
    "mutated_arg": """
def fill(xs): xs.append(input())
def h():
    xs = []
    fill(xs)
    os.system(xs[0])
""",
    "mutated_arg_param": """
def fill(xs, v): xs['a'] = v
def h():
    xs = {}
    fill(xs, input())
    os.system(xs['a'])
""",
    "generator": """
def gen(): yield input()
def h():
    for x in gen(): os.system(x)
""",
    "async_await": """
async def go(v): os.system(v)
async def h(): await go(input())
""",
    "classmethod_cls": """
class S:
    @classmethod
    def go(cls, v): os.system(v)
def h(): S.go(input())
""",
    "staticmethod": """
class S:
    @staticmethod
    def go(v): os.system(v)
    def h(self): self.go(input())
""",
    "unbound": """
class S:
    def go(self, v): os.system(v)
def h(): S.go(S(), input())
""",
    "property": """
class S:
    @property
    def v(self): return input()
    def h(self): os.system(self.v)
""",
    "default_arg_source": """
def h(v=input()): os.system(v)
""",
    "class_attr": """
class S:
    v = input()
    def h(self): os.system(self.v)
""",
    "class_body_sink": """
class S:
    os.system(input())
""",
    "main_block": """
def go(v): os.system(v)
if __name__ == '__main__':
    x = input()
    go(x)
""",
    "func_returns_obj": """
class S:
    def go(self, v): os.system(v)
def mk(): return S()
def h(): mk().go(input())
""",
    "dispatch_dict": """
def go(v): os.system(v)
T = {'a': go}
def h(): T['a'](input())
""",
    "typed_param": """
class S:
    def go(self, v): os.system(v)
def h(s: S): s.go(input())
""",
    "with_obj": """
class S:
    def __enter__(self): return self
    def __exit__(self, *a): pass
    def go(self, v): os.system(v)
def h():
    with S() as s: s.go(input())
""",
    "dataclass": """
from dataclasses import dataclass
@dataclass
class S:
    v: str
def h():
    s = S(input())
    os.system(s.v)
""",
    "return_tuple": """
def two(): return input(), 'a'
def h():
    a, b = two()
    os.system(a)
""",
    "local_import_sink": """
def h():
    import subprocess as sp
    sp.run(input(), shell=True)
""",
    "match_stmt": """
def h():
    match input():
        case x: os.system(x)
""",
    "walrus": """
def h():
    if (v := input()): os.system(v)
""",
    "flask_service": """
import sqlite3
from flask import request, Flask
app=Flask(__name__)
class Repo:
    def __init__(self, conn): self.conn = conn
    def find(self, name): return self.conn.execute("select * from t where n='%s'" % name)
class Service:
    def __init__(self): self.repo = Repo(sqlite3.connect('x'))
    def search(self, q): return self.repo.find(q)
svc = Service()
@app.route('/x')
def x(): return str(svc.search(request.args.get('q')))
""",
    "di_typed": """
class R:
    def go(self, v): os.system(v)
class S:
    def __init__(self, r: R): self.r = r
    def h(self): self.r.go(input())
""",
    "di_untyped": """
class R:
    def go(self, v): os.system(v)
class S:
    def __init__(self, r): self.r = r
    def h(self): self.r.go(input())
s = S(R())
s.h()
""",
    "builder": """
class B:
    def __init__(self): self.p = []
    def add(self, v):
        self.p.append(v)
        return self
    def run(self): os.system(' '.join(self.p))
def h(): B().add('ls').add(input()).run()
""",
    "comp_sink": """
def h(): [os.system(x) for x in [input()]]
""",
    "closure_returned": """
def mk():
    v = input()
    def run(): os.system(v)
    return run
def h(): mk()()
""",
    "decorator_wrapper": """
def deco(f):
    def w(*a): return f(*a)
    return w
@deco
def go(v): os.system(v)
def h(): go(input())
""",
    "higher_order": """
def apply(f, v): f(v)
def go(v): os.system(v)
def h(): apply(go, input())
""",
    "alias_obj": """
class S:
    def set(self, v): self.v = v
    def go(self): os.system(self.v)
def h():
    a = S(); a.set(input()); b = a; b.go()
""",
    "list_of_objs": """
class S:
    def go(self, v): os.system(v)
def h():
    for s in [S(), S()]: s.go(input())
""",
    "self_chain": """
class S:
    def a(self): self.x = input()
    def b(self): self.y = self.x
    def c(self): os.system(self.y)
""",
    "nonlocal": """
def h():
    v = ''
    def setv():
        nonlocal v
        v = input()
    setv()
    os.system(v)
""",
    "nested_class": """
class O:
    class I:
        def go(self, v): os.system(v)
def h(): O.I().go(input())
""",
    "executor": """
from concurrent.futures import ThreadPoolExecutor
def go(v): os.system(v)
def h():
    with ThreadPoolExecutor() as ex: ex.submit(go, input())
""",
    "kwargs_obj": """
class S:
    def __init__(self, **kw): self.c = kw.get('c')
    def go(self): os.system(self.c)
def h(): S(c=input()).go()
""",
    "try_ret": """
def g():
    try: return input()
    finally: pass
def h(): os.system(g())
""",
    "template_method": """
class B:
    def h(self): self.go(input())
class S(B):
    def go(self, v): os.system(v)
""",
    "getter_prop_obj": """
class S:
    def __init__(self, v): self._v = v
    @property
    def v(self): return self._v
def h():
    s = S(input())
    os.system(s.v)
""",
    "cond_import": """
try:
    import subprocess as sp
except ImportError: sp = None
def h(): sp.run(input(), shell=True)
""",
    "swap": """
def h():
    a, b = input(), 'ls'
    a, b = b, a
    os.system(b)
""",
    "enumerate_loop": """
def h():
    for i, x in enumerate([input()]): os.system(x)
""",
    "global_append": """
Q = []
def a(): Q.append(input())
def b(): os.system(Q[0])
""",
    "dataclass_kw_default": """
from dataclasses import dataclass
@dataclass
class S:
    v: str = 'x'
    def go(self): os.system(self.v)
def h():
    S(v=input()).go()
""",
    "call_dunder": """
class S:
    def __call__(self, v): os.system(v)
def h():
    s = S(); s(input())
""",
    "super_init": """
class B:
    def __init__(self, v): self.v = v
class S(B):
    def __init__(self, v): super().__init__(v)
    def go(self): os.system(self.v)
def h(): S(input()).go()
""",
    "recursion_state": """
class S:
    def walk(self, n, v):
        if n: self.walk(n-1, v)
        else: self.out = v
    def go(self, v):
        self.walk(3, v); os.system(self.out)
def h(): S().go(input())
""",
    "loop_forever": """
def go(v): os.system(v)
def h():
    while True: go(input())
""",
}

SAFE = {
    "helper_guard": """
OK = ('a','b')
def go(v):
    if v not in OK: return
    os.system(v)
def h(): go(input())
""",
    "helper_guard_ret": """
OK = ('a','b')
def clean(v):
    if v in OK: return v
    return 'a'
def h(): os.system(clean(input()))
""",
    "clean_instance": """
class S:
    def __init__(self, v): self.v = v
    def go(self): os.system(self.v)
def h():
    s = S('ls'); s.go()
    input()
""",
    "other_field": """
class S:
    def __init__(self, v): self.v = v; self.c = 'ls'
    def go(self): os.system(self.c)
def h():
    s = S(input()); s.go()
""",
    "two_instances": """
class S:
    def __init__(self, v): self.v = v
    def go(self): os.system(self.v)
def h():
    a = S(input())
    b = S('ls')
    b.go()
""",
    "override": """
class B:
    def go(self, v): os.system(v)
class S(B):
    def go(self, v): print(v)
def h(): S().go(input())
""",
    "global_shadow": """
X = input()
def h():
    X = 'ls'
    os.system(X)
""",
    "param_shadows_func": """
def go(v): os.system(v)
def h(go): go(input())
""",
    "bare_name_not_method": """
class S:
    def go(self, v): os.system(v)
    def h(self): go(input())
""",
    "closure_clean": """
def h():
    v = input()
    def inner(v): os.system(v)
    inner('ls')
""",
    "sanitized_field": """
import shlex
class S:
    def __init__(self, v): self.v = shlex.quote(v)
    def go(self): os.system(self.v)
def h(): S(input()).go()
""",
    "alias_reassigned": """
def go(v): os.system(v)
def ok(v): print(v)
def h():
    f = go
    f = ok
    f(input())
""",
    "list_clean": """
def h():
    xs = []; ys = []
    xs.append(input())
    os.system(' '.join(ys))
""",
    "append_reset": """
def h():
    xs = []
    xs.append(input())
    xs = []
    os.system(' '.join(xs))
""",
    "int_global": """
X = int(input())
def h(): os.system(str(X))
""",
    "dataclass_other": """
from dataclasses import dataclass
@dataclass
class S:
    v: str
    w: str
def h():
    s = S(input(), 'ls')
    os.system(s.w)
""",
    "self_state_overwrite": """
class S:
    def go(self):
        self.v = input()
        self.v = 'ls'
        os.system(self.v)
""",
    "loop_body_overwrite": """
def h():
    x = input()
    for i in range(3):
        x = 'ls'
        os.system(x)
""",
    "append_unrelated": """
class S:
    def __init__(self): self.a = []; self.b = []
    def add(self, v): self.a.append(v)
    def go(self): os.system(' '.join(self.b))
def h():
    s = S(); s.add(input()); s.go()
""",
    "dataclass_other2": """
from dataclasses import dataclass
@dataclass
class S:
    v: str
    w: str = 'ls'
def h():
    s = S(v=input())
    os.system(s.w)
""",
    "param_field_set": """
def name(u, n): u.name = n
def h(u):
    name(u, input())
    os.system(u.id)
""",
    "swap_clean": """
def h():
    a, b = input(), 'ls'
    os.system(b)
""",
    "mut_rebound": """
def fill(xs):
    xs = []
    xs.append(input())
def h():
    xs = ['ls']
    fill(xs)
    os.system(xs[0])
""",
    "validated_self": """
class S:
    def set(self, v):
        if v not in ('a', 'b'): raise ValueError()
        self.v = v
    def go(self): os.system(self.v)
def h():
    s = S(); s.set(input()); s.go()
""",
    "same_method_other_class": """
class A:
    def go(self, v): os.system(v)
class B:
    def go(self, v): print(v)
def h(): B().go(input())
""",
    "closure_same_name": """
def a():
    v = 'ls'
    def run(): os.system(v)
    return run
def b():
    v = input()
    a()()
""",
    "session_add": """
def h(session, U):
    session.add(U(input()))
    r = session.find('x')
    os.system(r)
""",
    "case_body": """
def h():
    x = input()
    match 1:
        case 1:
            x = 'ls'
            os.system(x)
""",
    "reset_field": """
class S:
    def set(self, v): self.v = v
    def clear(self): self.v = 'ls'
    def go(self): os.system(self.v)
def h():
    s = S(); s.set(input()); s.clear(); s.go()
""",
    "unused_lambda": """
def h():
    f = lambda c: os.system(c)
    print(input())
    f('ls')
""",
    "thread_clean": """
import threading
def go(v): os.system(v)
def h():
    x = input()
    threading.Thread(target=go, args=('ls',)).start()
""",
}


class SameFileFlowTests(unittest.TestCase):
    def analyze(self, source):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("import os\n" + source, encoding="utf-8")
            return TaintEngine().analyze_files(root)

    def test_vulnerable_flows_are_reported_once(self):
        for name, source in VULNERABLE.items():
            with self.subTest(name):
                self.assertEqual(len(self.analyze(source)), 1)

    def test_safe_flows_are_not_reported(self):
        for name, source in SAFE.items():
            with self.subTest(name):
                self.assertEqual(self.analyze(source), [])


if __name__ == "__main__":
    unittest.main()
