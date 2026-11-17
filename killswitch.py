"""
A real kill-switch — FR01-07 ("dashboard shall display a kill-switch
control that immediately halts all active testing operations"), FR06-09,
NFR06-01 ("halt within 1 second of activation").

Deliberately a plain module-level flag, not a class — same reasoning as
approval.py's module-level pending-request dict: there's only ever one
engagement running at a time in this system, so one process-wide switch is
the right granularity, not something that needs to be threaded through
every call site as an argument.

Two halves to "immediately halt":
  1. `activate()` is checked by Agents/coded_tools.py's `_run`/
     `_exec_python_in_kali` before every single shell/python invocation —
     so no NEW command starts once the switch is flipped.
  2. Anything ALREADY running (e.g. a multi-minute sqlmap dump) won't
     notice a flag — server/routers/graph.py's /kill endpoint also calls
     DockerAgent.kill_all_tools() to pkill known tool processes inside the
     Kali container directly, which is what actually stops it within ~1s
     instead of waiting for it to finish on its own.
`reset()` is called at the start of every new run (agent.py) so a previous
engagement's kill doesn't silently block a brand new one forever.
"""
import datetime
from typing import Optional

_active = False
_activated_at: Optional[str] = None


def activate() -> str:
    global _active, _activated_at
    _active = True
    _activated_at = datetime.datetime.now().isoformat()
    return _activated_at


def reset() -> None:
    global _active, _activated_at
    _active = False
    _activated_at = None


def is_active() -> bool:
    return _active


def activated_at() -> Optional[str]:
    return _activated_at
