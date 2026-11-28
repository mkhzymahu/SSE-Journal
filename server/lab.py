"""Attack lab endpoints (deliberately vulnerable demo targets, clearly separated).

The frequency, tamper and brute-force attacks run in the browser against data
from /api/cloud/view. Only the timing lab needs a server-side target.
"""
import hmac
import os
import time

from flask import Blueprint, jsonify, request

from .auth import err, login_required

bp = Blueprint("lab", __name__, url_prefix="/api/lab")
LAB_SECRET = os.urandom(4).hex()  # 8 hex chars, regenerated at every process start


def _naive_equal(a: str, b: str) -> bool:
    """Early-exit comparison with ~150us of work per matching char (amplified so the
    leak is measurable over HTTP in a demo; real leaks are smaller but still exploitable)."""
    if len(a) != len(b):
        return False
    for x, y in zip(a, b):
        if x != y:
            return False
        end = time.perf_counter_ns() + 150_000
        while time.perf_counter_ns() < end:
            pass
    return True


@bp.post("/timing")
@login_required
def timing():
    d = request.get_json(silent=True) or {}
    guess, mode = str(d.get("guess", ""))[:16], d.get("mode")
    t0 = time.perf_counter_ns()
    if mode == "naive":
        ok = _naive_equal(guess, LAB_SECRET)
    elif mode == "constant":
        ok = hmac.compare_digest(guess.encode(), LAB_SECRET.encode())
        end = time.perf_counter_ns() + 150_000 * len(LAB_SECRET)  # fixed cost, independent of the guess
        while time.perf_counter_ns() < end:
            pass
    else:
        return err("mode must be naive or constant")
    return jsonify({"match": ok, "micros": round((time.perf_counter_ns() - t0) / 1000, 1)})
