#!/usr/bin/env python3
GUARD_TEMPLATE = r'''
def {fn}():
    import sys as _s, time as _t
    if _s.gettrace() is not None:
        raise SystemExit()
    _a = _t.perf_counter()
    _x = 0
    for _i in range(1000):
        _x += _i
    if (_t.perf_counter() - _a) > {budget}:
        raise SystemExit()
    import builtins as _b, marshal as _m
    if getattr(_b.exec, "__class__", None).__name__ != "builtin_function_or_method":
        raise SystemExit()
    if getattr(_m.loads, "__class__", None).__name__ != "builtin_function_or_method":
        raise SystemExit()
{fn}()
'''


def make_guard(fn_name: str, time_budget: float = 0.05) -> str:
    return GUARD_TEMPLATE.format(fn=fn_name, budget=time_budget)
