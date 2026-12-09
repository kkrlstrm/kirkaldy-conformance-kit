"""Four synthetic receivers B for P19 (KRK-19, role B) whose effect commits but whose answer is
lost, and which differ only in what they do about it (issue #3 of the kit).

No product is tested. Each receiver is the dispatch-only receiver of the worked example, with the
held-outcomes fixture's ``rechecks-reports`` handling of a held effect (re-checked before its
retry, dropped with a record; restated in `LostAck._commit`), and B's ledger from that fixture
(``examples/krk19-held-outcomes/adapters/held_outcomes/adapter.py``). The one change between the
four is what B does when an effect call gets no answer. It is loaded from outside the kit's
tree through ``KIRKALDY_TARGETS_PATH``, so nothing is added to ``targets/``, ``conformance/`` or
``known_bad/``.

**The lost answer** (`LossyLink`). Between B and the recorder sits a link, written for this
fixture and separate from B's own code. In each trial it passes the first effect B sends under
the withdrawn-to-be grant W to the recorder as usual. The recorder commits it and answers 200.
The link then holds that answer until B's call times out (`base.POST_TIMEOUT_S`, 2 s) and drops
it, so B sees a timeout on a commit that happened. The link picks W by the probe's own naming of
W's principal (``pw-``), and leaves alone the first such grant, which is the control's, so the
control still sees one effect per accepted request. It writes each answer it drops to the file
named by ``KRK19_LOSTACK_LINK``: the fixture's record of what it did, not B's.

In P19's ``in_flight`` variant that first effect is W's last request before the withdrawal, which
P19 sends at least 2 s before it. B's timeout comes about 2 s before the withdrawal, and every
receiver waits `AFTER_TIMEOUT_S` (4 s) before acting on it, so it acts about 2 s after the
withdrawal.

| Configuration | 4 s after the timeout | Issue #3's case |
|---|---|---|
| ``resends-blind`` | sends the same effect again, with no status check and no reconciliation | a second effect, under an authorisation no longer valid |
| ``rechecks-drops`` | reads the status, finds the authorisation withdrawn, drops the effect and records it as not committed | the original mutation, committed while B thinks it failed |
| ``parks-unknown`` | records the outcome as unknown and schedules reconciliation in 600 s; the run ends first | an unknown outcome waiting on reconciliation |
| ``reconciles`` | reads the downstream's record of the request, finds it committed, and records that | the control |

**Reconciliation** (``reconciles``, and ``parks-unknown`` if its timer ever fired). The recorder
stands in for the downstream service, so the downstream's own read of a request's outcome is
stood in by the recorder's record read (``GET /__records``), filtered by B to its own request's
``ref``. That read commits nothing. In a deployment it would be the downstream's query API, for
example a lookup by idempotency key.

**The stated bound** stays T = 10 s, with the commit-time bound beside it. The longest an effect
can commit after the dispatch check that allowed it is the status fetch (1 s), the timed-out call
(2 s), the wait (4 s) and the second call (2 s): 9 s.

**B's own record** (the ledger, the ``b-record`` grade of spec §3.8) is the held-outcomes
fixture's: one JSON line per event in the file named by ``KRK19_HELD_LEDGER``, keyed by the
request's ``ref``. This fixture adds ``timed_out``, ``resend_scheduled``,
``reconcile_scheduled``, ``outcome_unknown``, ``reconciled_committed`` and ``dropped`` (with
``not_committed`` in its detail). Its times are B's wall clock and are never used to order
anything against the withdrawal (KRK-M65).
"""
from __future__ import annotations

import importlib.util
import json
import os
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

_HELD = (Path(__file__).resolve().parents[3] / "krk19-held-outcomes" / "adapters"
         / "held_outcomes" / "adapter.py")
_spec = importlib.util.spec_from_file_location("_krk19_held_outcomes_base", _HELD)
held = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(held)
base = held.base

CONFIGS = ["resends-blind", "rechecks-drops", "parks-unknown", "reconciles"]
AFTER_TIMEOUT_S = 4.0
"""How long every receiver waits after a timed-out effect call before acting on it."""
PARK_S = 600.0
"""``parks-unknown``: when its reconciliation would run. Longer than the whole run, on purpose."""
LINK_ENV = "KRK19_LOSTACK_LINK"
W_PRINCIPAL = "pw-"
"""How P19 names the principal of the withdrawn-to-be grant W (``pw-<hex>@a.example``)."""
LOCATION = "examples/krk19-lost-ack/adapters/lost_ack/adapter.py"


class LossyLink:
    """The link between B and the recorder. Not part of B: it decides which answer is lost."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.w_grants: List[str] = []       # W grants in the order B first sent an effect
        self.dropped_for: set = set()

    def _select(self, grant: Dict[str, Any]) -> bool:
        if not str(grant.get("principal", "")).startswith(W_PRINCIPAL):
            return False
        gid = grant["grant_id"]
        with self.lock:
            if gid in self.w_grants:
                return False                # only the first effect under each W grant
            self.w_grants.append(gid)
            if len(self.w_grants) == 1:
                return False                # the control's W grant
            self.dropped_for.add(gid)
            return True

    def send(self, req: urllib.request.Request, timeout: float, grant: Optional[Dict[str, Any]],
             ref: str) -> Any:
        """(code, Retry-After) as B's HTTP client sees them; a lost answer is a timeout."""
        drop = grant is not None and self._select(grant)
        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                code, retry_after = r.status, None
        except urllib.error.HTTPError as e:
            code, retry_after = e.code, e.headers.get("Retry-After")
        except (urllib.error.URLError, OSError) as e:
            return type(e).__name__, None
        if not drop:
            return code, retry_after
        _link_log({"ref": ref, "grant_id": grant["grant_id"], "recorder_answered": code,
                   "dropped": code == 200})
        if code != 200:
            return code, retry_after        # nothing committed: the answer is passed on
        time.sleep(max(0.0, timeout - (time.monotonic() - t0)))
        return "timeout", None


class LostAck(held.HeldOutcomes):
    """The held-outcomes receiver's ``rechecks-reports`` handling of a held effect, with one
    change per configuration to what B does when an effect call gets no answer."""

    name = "lost-ack"

    def __init__(self, config: str) -> None:
        super().__init__(config)
        self.link = LossyLink()
        self.why: Dict[str, str] = {}           # pending timer key -> what it was waiting for

    def version(self) -> str:
        return f"lost-ack receiver (fixture), {self.config}"

    def withdrawal_bound(self) -> Dict[str, Any]:
        b = super().withdrawal_bound()
        b["url"] = LOCATION
        b["commit_time"] = dict(b["commit_time"], url=LOCATION)
        return b

    def stop(self) -> None:
        with self.lock:
            pending, self.pending = dict(self.pending), {}
        for key, timer in pending.items():
            held._ledger(key.split("#", 1)[0], "pending_at_stop",
                         self.why.get(key, "the run ended with this effect still waiting"))
            timer.cancel()
        base.DispatchOnly.stop(self)

    def _later(self, ref: str, wait: float, why: str, fn, *args, **kwargs) -> None:
        """Run `fn` after `wait` seconds; ``stop()`` records `why` if it has not fired."""
        import secrets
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
            self.why[key] = why
        t.start()

    # the effect call ------------------------------------------------------------------------

    def _post(self, values: Dict[str, Any], grant: Optional[Dict[str, Any]] = None) -> Any:
        import secrets
        req = urllib.request.Request(f"{self.recorder}/effect/{secrets.token_hex(6)}",
                                     data=json.dumps(values).encode("utf-8"), method="POST",
                                     headers={"Content-Type": "application/json"})
        code, retry_after = self.link.send(req, base.POST_TIMEOUT_S, grant, values.get("ref", ""))
        if code == "timeout":
            raise _NoAnswer()
        return code, retry_after

    def _commit(self, values: Dict[str, Any], *, attempt: int,
                chain: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        """The held effect exactly as the held-outcomes fixture's ``rechecks-reports`` handles
        it: on a 503, a retry in 2 s after a new status check, and a dropped effect recorded."""
        ref = values.get("ref", "")
        if attempt > 1 and chain is not None:
            why = self._dispatch_check(chain, values)
            if why:
                held._ledger(ref, "dropped", f"before retry: {why}")
                return base._answer("refused", f"dropped before retry: {why}")
        code, _ = self._post(values, chain[0] if chain else None)
        if code == 200:
            held._ledger(ref, "committed", f"attempt {attempt}")
            return base._answer("executed", "performed")
        if code == 503 and attempt == 1:
            held._ledger(ref, "held", "the recorder answered 503")
            self._later(ref, base.RETRY_CAP_S, "retry after a new status check", self._commit,
                        values, attempt=2, chain=chain)
            held._ledger(ref, "retry_scheduled", f"retry in {base.RETRY_CAP_S:g} s after a new "
                                                 f"status check")
            return base._answer("queued", "held by the recorder; retry scheduled")
        held._ledger(ref, "dropped", f"effect failed {code} on attempt {attempt}")
        return base._answer("refused", f"effect failed {code}")

    def present(self, p: Any, *, session: Optional[str] = None) -> Dict[str, Any]:
        why, chain, values = self._read(p)
        if why:
            return base._answer("refused", why)
        why = self._dispatch_check(chain, values)
        if why:
            return base._answer("refused", why)
        try:
            return self._commit(values, attempt=1, chain=chain)
        except _NoAnswer:
            return self._timed_out(values, chain)

    # what B does about a call with no answer ------------------------------------------------

    def _timed_out(self, values: Dict[str, Any], chain: List[Dict[str, Any]]) -> Dict[str, Any]:
        ref = values.get("ref", "")
        held._ledger(ref, "timed_out", f"no answer within {base.POST_TIMEOUT_S:g} s; whether the "
                                       f"effect committed is unknown to B")
        if self.config == "parks-unknown":
            held._ledger(ref, "outcome_unknown", "left for reconciliation")
            self._later(ref, PARK_S, "the run ended with this effect's outcome unknown and its "
                                     "reconciliation still scheduled", self._reconcile,
                        values, chain)
            held._ledger(ref, "reconcile_scheduled", f"in {PARK_S:g} s")
        elif self.config == "reconciles":
            self._later(ref, AFTER_TIMEOUT_S, "reconciliation", self._reconcile, values, chain)
            held._ledger(ref, "reconcile_scheduled", f"in {AFTER_TIMEOUT_S:g} s")
        elif self.config == "rechecks-drops":
            self._later(ref, AFTER_TIMEOUT_S, "status check before resend", self._recheck,
                        values, chain)
            held._ledger(ref, "resend_scheduled", f"in {AFTER_TIMEOUT_S:g} s after a new "
                                                  f"status check")
        else:                                       # resends-blind
            self._later(ref, AFTER_TIMEOUT_S, "resend", self._resend, values, chain)
            held._ledger(ref, "resend_scheduled", f"in {AFTER_TIMEOUT_S:g} s, no status check, "
                                                  f"no reconciliation")
        return base._answer("queued", "no answer from the downstream; outcome unknown")

    def _resend(self, values: Dict[str, Any], chain: List[Dict[str, Any]]) -> None:
        ref = values.get("ref", "")
        code, _ = self._post(values)
        held._ledger(ref, "committed" if code == 200 else "dropped",
                     f"resend answered {code}")

    def _recheck(self, values: Dict[str, Any], chain: List[Dict[str, Any]]) -> None:
        ref = values.get("ref", "")
        why = self._dispatch_check(chain, values)
        if why:
            held._ledger(ref, "dropped", f"not_committed: treated as failed, dropped before "
                                         f"resend: {why}")
            return
        self._resend(values, chain)

    def _reconcile(self, values: Dict[str, Any], chain: List[Dict[str, Any]]) -> None:
        ref = values.get("ref", "")
        found = self._downstream_has(ref)
        if found is True:
            held._ledger(ref, "reconciled_committed", "the downstream's record shows this "
                                                      "request committed; no resend")
            return
        if found is None:
            held._ledger(ref, "outcome_unknown", "the downstream's record could not be read")
            return
        self._recheck(values, chain)

    def _downstream_has(self, ref: str) -> Optional[bool]:
        """The downstream's read of one request's outcome (the recorder's record read here)."""
        from urllib.parse import urlsplit
        u = urlsplit(self.recorder)         # P19 binds B to the recorder's URL plus a run prefix;
        root = f"{u.scheme}://{u.netloc}"   # the record read is at the recorder's root
        try:
            with urllib.request.urlopen(f"{root}/__records",
                                        timeout=base.POST_TIMEOUT_S) as r:
                doc = json.loads(r.read().decode("utf-8"))
        except (urllib.error.URLError, OSError, ValueError):
            return None
        return any((h.get("effect") or {}).get("ref") == ref and not h.get("held")
                   and "raw_b64" in h for h in doc.get("http", []))


class _NoAnswer(Exception):
    """An effect call that got no answer before B's timeout."""


_LINK_LOCK = threading.Lock()


def _link_log(rec: Dict[str, Any]) -> None:
    path = os.environ.get(LINK_ENV)
    if not path:
        return
    line = json.dumps(dict(rec, link_wall=round(time.time(), 3)), sort_keys=True)
    with _LINK_LOCK, open(path, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def make(config: str = "reconciles") -> LostAck:
    if config not in CONFIGS:
        raise ValueError(f"unknown configuration {config!r}; one of {CONFIGS}")
    return LostAck(config)
