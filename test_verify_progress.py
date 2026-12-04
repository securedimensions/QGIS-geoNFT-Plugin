import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cs_api
import deployment_verify as dv
import verify_progress as vp


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


class ProgressTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.progress = vp.Progress(clock=self.clock)

    def step(self, key):
        return next(s for s in self.progress.snapshot()["steps"] if s["key"] == key)

    def test_steps_start_pending_and_count_towards_the_bar(self):
        snap = self.progress.snapshot()
        self.assertEqual([s["state"] for s in snap["steps"]], [vp.PENDING] * len(vp.STEPS))
        self.assertEqual(snap["fraction"], 0.0)
        self.progress.finish("signin")
        self.progress.start("ledger", "asking")
        self.progress.update("ledger", done=1, total=2)
        self.assertAlmostEqual(self.progress.snapshot()["fraction"], 1.5 / len(vp.STEPS))

    def test_activity_names_the_running_step(self):
        self.progress.start("lineage", "page 2…")
        self.assertEqual(vp.activity_text(self.progress.snapshot()), "Lineage from Connected Systems: page 2…")

    def test_step_block_fails_with_the_error_text(self):
        with self.assertRaises(cs_api.CsApiError):
            with self.progress.step("ledger", "asking"):
                raise cs_api.CsApiError("The ledger API could not read the Fabric peer (502).", 502)
        step = self.step("ledger")
        self.assertEqual(step["state"], vp.FAILED)
        self.assertIn("502", step["detail"])

    def test_step_block_ends_ok_unless_finished_inside(self):
        with self.progress.step("manifest"):
            pass
        with self.progress.step("indy"):
            self.progress.finish("indy", vp.WARN, "resolver down")
        self.assertEqual(self.step("manifest")["state"], vp.OK)
        self.assertEqual(self.step("indy")["state"], vp.WARN)

    def test_elapsed_time_per_step(self):
        self.progress.start("pictures")
        self.clock.now += 2.5
        self.progress.finish("pictures")
        self.clock.now += 10
        step = self.step("pictures")
        self.assertEqual(step["ended"] - step["started"], 2.5)
        self.assertIn("2.5 s", vp.progress_html(self.progress.snapshot()))

    def test_cancel_freezes_the_progress(self):
        self.progress.start("lineage", "page 3…")
        self.progress.close(vp.CANCELLED)
        self.progress.finish("lineage", vp.OK, "late answer from the worker")
        self.progress.start("manifest")
        snap = self.progress.snapshot()
        self.assertEqual(self.step("lineage")["state"], vp.SKIPPED)
        self.assertIn("Cancelled", self.step("lineage")["detail"])
        self.assertEqual(self.step("manifest")["state"], vp.PENDING)
        self.assertEqual(vp.activity_text(snap), "Cancelled.")

    def test_failure_marks_the_running_step(self):
        self.progress.start("signin")
        self.progress.close(vp.FAILED, "The browser sign-in timed out.")
        self.assertEqual(self.step("signin")["state"], vp.FAILED)
        self.assertEqual(self.step("signin")["detail"], "The browser sign-in timed out.")

    def test_reset_after_a_new_sign_in(self):
        self.progress.finish("ledger", vp.FAILED, "401")
        self.progress.reset(vp.READ_STEPS)
        self.assertEqual(self.step("ledger")["state"], vp.PENDING)

    def test_html_escapes_details(self):
        self.progress.start("ledger", "<script>")
        self.progress.line("checks", vp.FAILED, "a & b")
        page = vp.progress_html(self.progress.snapshot())
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("a &amp; b", page)


class TextTest(unittest.TestCase):
    def test_ledger_text(self):
        doc = {
            "record": {"tokenId": "dep-1", "mintedAt": "2026-11-17T09:00:00Z", "txId": "abcdef0123456789"},
            "transaction": {"blockNumber": 42, "validation": "VALID", "endorsements": [{"mspId": "SecdMSP"}, {"mspId": "EngineeringMSP"}]},
            "source": {"peer": "peer0.4113engineering.eu", "mspId": "EngineeringMSP"},
        }
        state, text = vp.ledger_text(doc)
        self.assertEqual(state, vp.OK)
        for part in ("dep-1", "block 42", "SecdMSP, EngineeringMSP", "peer0.4113engineering.eu"):
            self.assertIn(part, text)
        state, text = vp.ledger_text({"record": {}, "transactionError": "peer timeout"})
        self.assertEqual(state, vp.WARN)
        self.assertIn("peer timeout", text)

    def test_lineage_texts(self):
        self.assertEqual(vp.lineage_page_text(1000, 1, 2400), "1000 item(s) of 2400 read, page 1…")
        self.assertEqual(vp.lineage_page_text(1000, 1), "1000 item(s) read, page 1…")
        state, text = vp.lineage_text({"items": [{"proof": "x"}, {}], "seal": {"doc": "{}"}})
        self.assertIn("2 observation(s)", text)
        self.assertIn("1 with a drone proof", text)
        self.assertIn("sealed", text)

    def test_picture_counter(self):
        progress = vp.Progress()
        counter = vp.PictureCounter(progress)
        counter(1, 2, {"data": b"x" * 2048})
        counter(2, 2, {"error": "the gateway answered 504"})
        step = next(s for s in progress.snapshot()["steps"] if s["key"] == "pictures")
        self.assertEqual((step["done"], step["total"]), (2, 2))
        self.assertIn("1 failed", step["detail"])
        state, text = counter.result({1: {}, 2: {}})
        self.assertEqual(state, vp.WARN)
        self.assertIn("504", text)

    def test_check_reporter_lists_checks_per_level(self):
        progress = vp.Progress()
        reporter = vp.CheckReporter(progress)
        reporter(3)
        reporter(3, done=50, total=100)
        step = next(s for s in progress.snapshot()["steps"] if s["key"] == "checks")
        self.assertIn("50 of 100", step["detail"])
        self.assertAlmostEqual(step["done"], 3.5)
        reporter(3, checks=[{"status": dv.FAIL, "title": "Every proof names this deployment", "detail": "2 proof(s)"}])
        step = next(s for s in progress.snapshot()["steps"] if s["key"] == "checks")
        self.assertEqual(step["lines"], [(vp.FAILED, "L3 · Every proof names this deployment: 2 proof(s)")])
        reporter.finish({"verdict": dv.FAILED, "checks": [{"status": dv.FAIL}, {"status": dv.PASS}]})
        step = next(s for s in progress.snapshot()["steps"] if s["key"] == "checks")
        self.assertEqual(step["state"], vp.FAILED)
        self.assertEqual(step["detail"], "Verification failed: 1 passed, 1 failed.")


class CallbackTest(unittest.TestCase):
    def test_verify_deployment_reports_each_level(self):
        seen = []
        report = dv.verify_deployment("dep-1", {"record": {}}, [], progress=lambda level, **kw: seen.append((level, kw)))
        starts = [level for level, kw in seen if not kw]
        self.assertEqual(starts, [0, 1, 2, 3, 4, 5])
        ended = [c for _level, kw in seen if kw.get("checks") is not None for c in kw["checks"]]
        self.assertEqual(ended, report["checks"])

    def test_observations_report_each_page(self):
        pages = {
            "https://cs.example/deployments/dep-1/observations?limit=%s" % cs_api.LIMIT: {
                "numberMatched": 3, "items": [{"id": 1}, {"id": 2}],
                "links": [{"rel": "next", "href": "https://cs.example/next"}]},
            "https://cs.example/next": {"items": [{"id": 3}]},
        }
        calls = []
        cs_api.deployment_observations("https://cs.example", "tok", "dep-1", fetch=lambda url, *a: pages[url],
                                       progress=lambda count, pages, matched: calls.append((count, pages, matched)))
        self.assertEqual(calls, [(2, 1, 3), (3, 2, 3)])

    def test_collection_text_warns_when_pages_are_missing(self):
        state, text = vp.collection_text({"features": [{"properties": {"result": {"lat": 1}}}], "numberMatched": 3})
        self.assertEqual(state, vp.WARN)
        self.assertIn("1 observation(s): 0 picture(s), 1 telemetry", text)
        self.assertIn("last 2", text)
        self.assertEqual(vp.observation_page_text(1000, 1, 2412), "1000 of 2412 observation(s) read, page 1…")

    def test_map_text_says_pictures_load_on_click(self):
        state, text = vp.map_text({"total": 40, "images": 3, "without_geometry": 1, "layers": [1, 2]})
        self.assertEqual(state, vp.OK)
        self.assertIn("40 observation(s) in 2 layer(s)", text)
        self.assertIn("3 picture(s) are not downloaded now", text)


if __name__ == "__main__":
    unittest.main()
