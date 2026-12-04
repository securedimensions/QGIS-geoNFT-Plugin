"""Progress of a longer read (Verify against ledger, Show observations): what happens now, step by step.

The reads run on a worker thread (and the pictures on a pool under it); the
window that shows the progress runs on the QGIS thread. Progress is the shared,
locked state between them: the worker starts, updates and finishes steps, the
window polls snapshot() and draws it with progress_html(). After close() the
worker's late updates (for example after Cancel) are ignored.

This module has no QGIS imports so the tests run with plain Python.
"""

import contextlib
import html
import threading
import time

try:
    from . import deployment_verify, http_util
except ImportError:  # the tests import this module as top level
    import deployment_verify
    import http_util

PENDING, RUNNING, OK, WARN, FAILED, SKIPPED = "pending", "running", "ok", "warn", "failed", "skipped"
DONE_STATES = (OK, WARN, FAILED, SKIPPED)
CANCELLED = "cancelled"

STEPS = (
    ("signin", "Sign-in"),
    ("ledger", "NFT on the ledger"),
    ("lineage", "Lineage from Connected Systems"),
    ("manifest", "Manifest from Connected Systems"),
    ("observations", "Observations from Connected Systems"),
    ("pictures", "Pictures from IPFS"),
    ("indy", "Drone identity on Indy"),
    ("checks", "Checks L0 to L5"),
    ("results", "Results on the map"),
)
# The steps read again after a rejected token (401) and a new sign-in.
READ_STEPS = tuple(key for key, _title in STEPS if key not in ("signin", "results"))

# Show observations. The pictures are not downloaded here: one is read when its dot is clicked.
OBSERVATION_STEPS = (
    ("signin", "Sign-in"),
    ("observations", "Observations from Connected Systems"),
    ("map", "Drawing on the map"),
)

_ICONS = {
    PENDING: ("#8c959f", "○"),
    RUNNING: ("#0969da", "▶"),
    OK: ("#1a7f37", "✓"),
    WARN: ("#9a6700", "!"),
    FAILED: ("#c62828", "✗"),
    SKIPPED: ("#8c959f", "–"),
}
# Check statuses of deployment_verify, as line states.
CHECK_STATE = {deployment_verify.PASS: OK, deployment_verify.FAIL: FAILED, deployment_verify.SKIP: WARN,
               deployment_verify.INFO: SKIPPED}
VERDICT_STATE = {deployment_verify.VERIFIED: OK, deployment_verify.FAILED: FAILED, deployment_verify.INCOMPLETE: WARN}


class Progress:
    def __init__(self, steps=STEPS, clock=time.monotonic):
        self._clock = clock
        self._lock = threading.Lock()
        self._order = [key for key, _title in steps]
        self._steps = {key: self._blank(title) for key, title in steps}
        self._version = 0
        self._started = clock()
        self._ended = None
        self._outcome = None  # (state, text) once closed

    @staticmethod
    def _blank(title):
        return {"title": title, "state": PENDING, "detail": "", "started": None, "ended": None,
                "done": None, "total": None, "lines": []}

    def _change(self, key, fn):
        with self._lock:
            if self._outcome is not None:
                return
            fn(self._steps[key], self._clock())
            self._version += 1

    def start(self, key, detail=""):
        def fn(step, now):
            step.update(state=RUNNING, detail=detail, started=now, ended=None, done=None, total=None)
        self._change(key, fn)

    def update(self, key, detail=None, done=None, total=None):
        def fn(step, now):
            if step["state"] == PENDING:
                step.update(state=RUNNING, started=now)
            if detail is not None:
                step["detail"] = detail
            if done is not None:
                step["done"] = done
            if total is not None:
                step["total"] = total
        self._change(key, fn)

    def finish(self, key, state=OK, detail=None):
        def fn(step, now):
            step["state"] = state
            step["ended"] = now
            if step["started"] is None:
                step["started"] = now
            if detail is not None:
                step["detail"] = detail
        self._change(key, fn)

    def line(self, key, state, text):
        self._change(key, lambda step, _now: step["lines"].append((state, text)))

    def reset(self, keys):
        with self._lock:
            if self._outcome is not None:
                return
            for key in keys:
                self._steps[key] = self._blank(self._steps[key]["title"])
            self._version += 1

    @contextlib.contextmanager
    def step(self, key, detail=""):
        """Run a block as one step: failed with the error's text if it raises, else ok unless it finished itself."""
        self.start(key, detail)
        try:
            yield self
        except BaseException as err:
            self.finish(key, FAILED, str(err) or err.__class__.__name__)
            raise
        if self.state(key) == RUNNING:
            self.finish(key, OK)

    def state(self, key):
        with self._lock:
            return self._steps[key]["state"]

    def close(self, state, text=""):
        """End the run: running steps take state (cancelled ones are marked skipped), later updates are ignored."""
        with self._lock:
            if self._outcome is not None:
                return
            now = self._clock()
            for step in self._steps.values():
                if step["state"] == RUNNING:
                    step["state"] = SKIPPED if state == CANCELLED else state
                    step["ended"] = now
                    if state == CANCELLED:
                        step["detail"] = (step["detail"] + " Cancelled.").strip()
                    elif text and state == FAILED:
                        step["detail"] = text
            self._outcome = (state, text)
            self._ended = now
            self._version += 1

    @property
    def version(self):
        with self._lock:
            return self._version

    def snapshot(self):
        """{version, steps: [step + key], outcome, elapsed, fraction, now} as a copy for drawing."""
        with self._lock:
            now = self._clock()
            steps = []
            for key in self._order:
                step = dict(self._steps[key], key=key)
                step["lines"] = list(step["lines"])
                steps.append(step)
            return {
                "version": self._version,
                "steps": steps,
                "outcome": self._outcome,
                "elapsed": (self._ended if self._ended is not None else now) - self._started,
                "fraction": _fraction(steps),
                "now": now,
            }


def _fraction(steps):
    """Share of the work done: finished steps count 1, a running step its done/total."""
    if not steps:
        return 1.0
    total = 0.0
    for step in steps:
        if step["state"] in DONE_STATES:
            total += 1
        elif step["state"] == RUNNING and step["total"]:
            total += max(0.0, min(1.0, float(step["done"] or 0) / step["total"]))
    return total / len(steps)


def current(snapshot):
    """The running step (the last one started), or None."""
    running = [s for s in snapshot["steps"] if s["state"] == RUNNING]
    return running[-1] if running else None


def activity_text(snapshot):
    """One line for the top of the window: what happens now, or how the run ended."""
    outcome = snapshot["outcome"]
    if outcome is not None:
        state, text = outcome
        if state == CANCELLED:
            return "Cancelled."
        return text or "Done."
    step = current(snapshot)
    if step is None:
        return "Starting…"
    return "%s: %s" % (step["title"], step["detail"] or "…")


def seconds_text(seconds):
    seconds = max(0.0, float(seconds or 0))
    if seconds < 60:
        return "%.1f s" % seconds
    return "%d min %02d s" % (seconds // 60, seconds % 60)


def progress_html(snapshot):
    esc = lambda value: html.escape("" if value is None else str(value))  # noqa: E731
    parts = ["<table cellspacing='0' cellpadding='3' width='100%'>"]
    for step in snapshot["steps"]:
        color, icon = _ICONS[step["state"]]
        took = ""
        if step["started"] is not None:
            end = step["ended"] if step["ended"] is not None else snapshot["now"]
            took = seconds_text(end - step["started"])
        title = esc(step["title"])
        if step["state"] == RUNNING:
            title = "<b>%s</b>" % title
        elif step["state"] == PENDING:
            title = "<span style='color:#8c959f'>%s</span>" % title
        count = ""
        if step["state"] == RUNNING and step["total"] and step["key"] != "checks":
            count = " <span style='color:#57606a'>%s of %s</span>" % (esc(step["done"] or 0), esc(step["total"]))
        parts.append(
            "<tr><td valign='top' style='color:%s;font-size:large' width='22'>%s</td>"
            "<td valign='top'>%s%s%s</td><td valign='top' align='right' style='color:#57606a;white-space:nowrap'>%s</td></tr>"
            % (color, icon, title, count,
               "<br><small style='color:#57606a'>%s</small>" % esc(step["detail"]) if step["detail"] else "", esc(took)))
        for state, text in step["lines"]:
            line_color, line_icon = _ICONS[state]
            parts.append(
                "<tr><td></td><td colspan='2'><small><span style='color:%s'>%s</span> %s</small></td></tr>"
                % (line_color, line_icon, esc(text)))
    parts.append("</table>")
    return "".join(parts)


# ── What a finished read says ────────────────────────────────────────────────

def _short(value, length=12):
    text = "" if value is None else str(value)
    return text if len(text) <= length else text[:length] + "…"


def ledger_text(doc):
    """(state, detail) for the NFT the ledger API returned."""
    record = doc.get("record") or {}
    tx = doc.get("transaction")
    source = doc.get("source") or {}
    parts = ["NFT %s minted %s" % (_short(record.get("tokenId"), 40), record.get("mintedAt") or "at an unknown time")]
    if isinstance(tx, dict):
        parts.append("transaction %s in block %s (%s)" % (
            _short(record.get("txId")), tx.get("blockNumber"), tx.get("validation") or tx.get("validationCode")))
        endorsers = [e.get("mspId") for e in tx.get("endorsements") or [] if isinstance(e, dict)]
        if endorsers:
            parts.append("endorsed by %s" % ", ".join(str(m) for m in endorsers))
    if source:
        parts.append("answered by %s (%s)" % (source.get("peer") or "a peer", source.get("mspId") or "unknown MSP"))
    text = "; ".join(parts) + "."
    if not isinstance(tx, dict):
        return WARN, text + " The mint transaction could not be read: %s" % (doc.get("transactionError") or "not returned")
    return OK, text


def lineage_page_text(count, pages, matched=None):
    of = " of %d" % matched if isinstance(matched, int) and matched >= count else ""
    return "%d item(s)%s read, page %d…" % (count, of, pages)


def lineage_text(lineage):
    items = lineage.get("items") or []
    proofs = sum(1 for item in items if item.get("proof"))
    text = "%d observation(s) in storage order, %d with a drone proof, %s." % (
        len(items), proofs, "sealed by the gateway" if lineage.get("seal") else "no seal")
    return OK, text


def manifest_text(manifest, note):
    if manifest is None:
        return WARN, note or "Connected Systems did not serve the manifest."
    return OK, "Connected Systems serves the manifest; it is compared with the one on the ledger."


def observation_page_text(count, pages, matched=None):
    of = " of %d" % matched if isinstance(matched, int) and matched >= count else ""
    return "%d%s observation(s) read, page %d…" % (count, of, pages)


def collection_text(collection):
    """(state, detail) for the observations Show observations read."""
    features = collection.get("features") or []
    matched = collection.get("numberMatched")
    pictures = picture_count(features)
    text = "%d observation(s): %d picture(s), %d telemetry." % (len(features), pictures, len(features) - pictures)
    if isinstance(matched, int) and matched > len(features):
        return WARN, text + " Connected Systems counts %d but sent no next link for the last %d." % (
            matched, matched - len(features))
    return OK, text


def map_text(summary):
    """(state, detail) for map_layers.add_observations' summary."""
    text = "%d observation(s) in %d layer(s)" % (summary["total"], len(summary.get("layers") or []))
    if summary.get("images"):
        text += "; the %d picture(s) are not downloaded now, each one loads when you click its dot" % summary["images"]
    if summary.get("without_geometry"):
        text += "; %d without geometry (attribute table only)" % summary["without_geometry"]
    return OK, text + "."


def observations_text(members, note):
    if members is None:
        return WARN, note or "The observations could not be read."
    pictures = picture_count(members)
    return OK, "%d observation(s), %d of them picture(s)." % (len(members), pictures)


def picture_count(members):
    count = 0
    for member in members or []:
        fields = deployment_verify.observation_fields(member)
        if fields and fields["kind"] == deployment_verify.observation_view.IMAGE:
            count += 1
    return count


class PictureCounter:
    """The read_images progress callback: keeps count of downloaded bytes and failures for the step's detail."""

    def __init__(self, progress, key="pictures"):
        self.progress = progress
        self.key = key
        self.bytes = 0
        self.failed = 0
        self.first_error = None

    def __call__(self, done, total, outcome):
        if "data" in (outcome or {}):
            self.bytes += len(outcome["data"])
        else:
            self.failed += 1
            if self.first_error is None:
                self.first_error = (outcome or {}).get("error")
        detail = "%d of %d picture(s) read, %s" % (done, total, http_util.size_text(self.bytes))
        if self.failed:
            detail += ", %d failed" % self.failed
        self.progress.update(self.key, detail + "…", done=done, total=total)

    def result(self, images):
        total = len(images)
        read = total - self.failed
        text = "%d of %d picture(s) read and hashed (%s)." % (read, total, http_util.size_text(self.bytes))
        if self.failed:
            return WARN, text + " %d could not be read, for example: %s" % (self.failed, self.first_error)
        return OK, text


def indy_text(indy):
    attribs = indy.get("attribs") or []
    return OK, "DID document and %d ATTRIB transaction(s) read from %s." % (len(attribs), indy.get("resolver"))


class CheckReporter:
    """The verify_deployment progress callback: names the level being checked and lists each check as it ends."""

    LEVEL_COUNT = len(deployment_verify._LEVELS)

    def __init__(self, progress, key="checks"):
        self.progress = progress
        self.key = key

    def __call__(self, level, checks=None, done=None, total=None):
        name = deployment_verify._LEVELS.get(level, "L%s" % level)
        if checks is not None:
            for check in checks:
                state = CHECK_STATE.get(check["status"], SKIPPED)
                text = check["title"]
                if check["status"] != deployment_verify.PASS and check["detail"]:
                    text += ": %s" % _short(check["detail"], 160)
                self.progress.line(self.key, state, "%s · %s" % (name.split(" ", 1)[0], text))
            self.progress.update(self.key, done=level + 1, total=self.LEVEL_COUNT)
            return
        if done is not None and total:
            detail = "%s: %d of %d drone proof(s) checked…" % (name, done, total)
            self.progress.update(self.key, detail, done=level + float(done) / total, total=self.LEVEL_COUNT)
        else:
            self.progress.update(self.key, "%s…" % name, done=level, total=self.LEVEL_COUNT)

    def finish(self, report):
        counts = {}
        for check in report["checks"]:
            counts[check["status"]] = counts.get(check["status"], 0) + 1
        text = "%s: %s." % (deployment_verify._VERDICT_TEXT[report["verdict"]][1], ", ".join(
            "%d %s" % (counts[s], label) for s, label in (
                (deployment_verify.PASS, "passed"), (deployment_verify.FAIL, "failed"),
                (deployment_verify.SKIP, "skipped"), (deployment_verify.INFO, "for information"))
            if counts.get(s)))
        self.progress.finish(self.key, VERDICT_STATE[report["verdict"]], text)
