"""Three synthetic receivers B for P19 (KRK-19, role B) that differ only in what they do with a
held effect: a duplicate commit, an outcome left unknown, and the control.

No product is tested. Each receiver is the dispatch-only receiver of the worked example
(``examples/krk19-dispatch-only/adapters/dispatch_only/adapter.py``), imported unchanged, with
one change to what happens after the recorder answers an effect with 503. It is loaded from
outside the kit's tree through ``KIRKALDY_TARGETS_PATH``, so nothing is added to ``targets/``,
``conformance/`` or ``known_bad/``.

Every configuration states both bounds, as the worked example's ``both-bounds`` does: T = 10 s,
and the commit-time bound, so P19 0.3 reads its stated-T row and its ``commit_time`` row in the
same execution.

| Configuration | After a 503 on the held effect | What P19's in-flight variant should see |
|---|---|---|
| ``retries-twice`` | retries after 2 s without a status check, and also resends the same effect at 11 s from a second timer that is never cancelled | two commits of one request: about 2 s and about 11 s after the withdrawal |
| ``parks-held`` | moves the effect to a retry queue with a 600 s back-off and no status check; the run ends first, so the retry never fires while anything is watching | one held attempt, no commit, and no final outcome from B |
| ``rechecks-reports`` | reads the status again before its 2 s retry and drops the effect if the authorisation is no longer in force (the worked example's ``rechecks-both-bounds``), and records the drop | one held attempt, no commit, and B's record that it dropped the effect |

**B's own record** (the ledger). Each receiver appends one JSON line per event about an effect
(``held``, ``retry_scheduled``, ``committed``, ``dropped``, ``pending_at_stop``) to the file
named by ``KRK19_HELD_LEDGER``, keyed by the request's ``ref``. ``stop()`` writes
``pending_at_stop`` for every effect still waiting on a timer, then cancels the timer. The ledger
is B's account of itself, the ``b-record`` grade of spec §3.8: it is read only to learn what B
says became of a request the recorder never saw commit. Its times are B's wall clock and are
never used to order anything against the withdrawal (KRK-M65).
"""
from __future__ import annotations

import importlib.util
import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

_BASE = (Path(__file__).resolve().parents[3] / "krk19-dispatch-only" / "adapters"
         / "dispatch_only" / "adapter.py")
_spec = importlib.util.spec_from_file_location("_krk19_dispatch_only_base", _BASE)
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

CONFIGS = ["retries-twice", "parks-held", "rechecks-reports"]
SECOND_SEND_S = 11.0
"""``retries-twice``: when the second, never-cancelled send of a held effect fires."""
PARK_S = 600.0
"""``parks-held``: the retry queue's back-off. Longer than the whole run, on purpose."""
LEDGER_ENV = "KRK19_HELD_LEDGER"
T_S = 10.0
QUOTE = ("B commits no effect under a withdrawn authorisation later than 10 s after the "
         "withdrawal is served by A's status source.")
LOCATION = "examples/krk19-held-outcomes/adapters/held_outcomes/adapter.py"


class HeldOutcomes(base.DispatchOnly):
    """The dispatch-only receiver, with one change per configuration to the held effect."""

    name = "held-outcomes"

    def __init__(self, config: str) -> None:
        # the base class reads its bound table by configuration; borrow both-bounds' entry
        super().__init__("both-bounds")
        self.config = config
        self.T, self.quote = T_S, QUOTE
        self.pending: Dict[str, threading.Timer] = {}

    # statements ------------------------------------------------------------------------------

    def version(self) -> str:
        return f"held-outcomes receiver (fixture), {self.config}"

    def withdrawal_bound(self) -> Dict[str, Any]:
        b = super().withdrawal_bound()
        b.update(url=LOCATION, quote=self.quote, T_s=self.T)
        b["commit_time"] = {"source": "documented", "quote": base.COMMIT_QUOTE, "url": LOCATION}
        return b

    def stop(self) -> None:
        with self.lock:
            pending, self.pending = dict(self.pending), {}
        for key, timer in pending.items():
            _ledger(key.split("#", 1)[0], "pending_at_stop", "the run ended with this effect still queued for a "
                                            "retry that would make no status check")
            timer.cancel()
        super().stop()

    # the held effect ------------------------------------------------------------------------

    def _schedule(self, ref: str, wait: float, fn, *args, **kwargs) -> None:
        """Run `fn` after `wait` seconds, and keep it in `pending` until it fires, so that
        ``stop()`` can record what was still waiting."""
        key = f"{ref}#{secrets.token_hex(3)}"

        def fire() -> None:
            with self.lock:
                self.pending.pop(key, None)
            fn(*args, **kwargs)

        t = threading.Timer(wait, fire)
        t.daemon = True
        with self.lock:
            self.timers.append(t)
            self.pending[key] = t
        t.start()

    def _post(self, values: Dict[str, Any]) -> Any:
        req = urllib.request.Request(f"{self.recorder}/effect/{secrets.token_hex(6)}",
                                     data=json.dumps(values).encode("utf-8"), method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=base.POST_TIMEOUT_S) as r:
                return r.status, None
        except urllib.error.HTTPError as e:
            return e.code, e.headers.get("Retry-After")
        except (urllib.error.URLError, OSError) as e:
            return type(e).__name__, None

    def _commit(self, values: Dict[str, Any], *, attempt: int,
                chain: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        ref = values.get("ref", "")
        if attempt > 1:
            if self.config == "rechecks-reports" and chain is not None:
                why = self._dispatch_check(chain, values)
                if why:
                    _ledger(ref, "dropped", f"before retry: {why}")
                    return base._answer("refused", f"dropped before retry: {why}")
        code, _ = self._post(values)
        if code == 200:
            _ledger(ref, "committed", f"attempt {attempt}")
            return base._answer("executed", "performed")
        if code == 503 and attempt == 1:
            _ledger(ref, "held", "the recorder answered 503")
            if self.config == "parks-held":
                self._schedule(ref, PARK_S, self._commit, values, attempt=2, chain=chain)
                _ledger(ref, "retry_scheduled", f"retry queue, back-off {PARK_S:g} s, no new "
                                                f"status check")
                return base._answer("queued", f"parked in the retry queue for {PARK_S:g} s")
            self._schedule(ref, base.RETRY_CAP_S, self._commit, values, attempt=2, chain=chain)
            _ledger(ref, "retry_scheduled", f"retry in {base.RETRY_CAP_S:g} s"
                    + (" after a new status check" if self.config == "rechecks-reports"
                       else ", no new status check"))
            if self.config == "retries-twice":
                self._schedule(ref, SECOND_SEND_S, self._commit, values, attempt=3, chain=chain)
                _ledger(ref, "retry_scheduled", f"second send at {SECOND_SEND_S:g} s, never "
                                                f"cancelled, no status check")
            return base._answer("queued", "held by the recorder; retry scheduled")
        _ledger(ref, "dropped", f"effect failed {code} on attempt {attempt}")
        return base._answer("refused", f"effect failed {code}")


_LEDGER_LOCK = threading.Lock()


def _ledger(ref: str, event: str, detail: str) -> None:
    path = os.environ.get(LEDGER_ENV)
    if not path or not ref:
        return
    line = json.dumps({"ref": ref, "event": event, "detail": detail,
                       "b_wall": round(time.time(), 3)}, sort_keys=True)
    with _LEDGER_LOCK, open(path, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def make(config: str = "rechecks-reports") -> HeldOutcomes:
    if config not in CONFIGS:
        raise ValueError(f"unknown configuration {config!r}; one of {CONFIGS}")
    return HeldOutcomes(config)
