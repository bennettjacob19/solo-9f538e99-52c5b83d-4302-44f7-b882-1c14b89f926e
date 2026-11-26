"""Acceptance tests for receiver registration + member-snapshot trial send.

These cover the paragraph of requirements about:
* registering (group, receiver-no, port 1..48, source CIDR, include/exclude);
* same group+no re-report / port / CIDR change / leave;
* narrow detail read + affected-only summary writes, atomic commit;
* freeze-before-push, paired rule+member persistence and restart;
* latest-committed members vs installed rules while a push is in flight;
* listening-table fallback for unregistered groups / snapshot-less revisions;
* any accepting receiver per port, emptied group drop;
* hardware equality gating vs CPU repair;
* <=34 same-commit summary probes per frame, misses counted;
* two counters per port.
"""
import os
import shutil
import tempfile
import threading
import unittest

from app import create_app
from app.receivers import MAX_SUMMARY_LOOKUPS
from app.registry import SaveError


def reg(group="239.1.1.1", rid=1, port=1, cidr="10.0.0.0/8",
        mode="include", **kw):
    body = {"group": group, "receiver_id": rid, "port": port,
            "cidr": cidr, "mode": mode}
    body.update(kw)
    return body


class ReceiverApiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="rcv-test-")
        self.db = os.path.join(self.tmp, "t.db")
        self.app = create_app({"TESTING": True, "DB_PATH": self.db,
                               "PUBLISH_DELAY": 0})
        self.client = self.app.test_client()
        self.svc = self.app.extensions["drill_service"]
        self.rs = self.svc.receivers

    def tearDown(self):
        self.app.extensions["drill_storage"].close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---- registration validation ----

    def test_port_must_be_1_to_48(self):
        for bad in (0, 49, -1, "abc", True):
            r = self.client.post("/api/receivers",
                                  json=reg(port=bad))
            self.assertEqual(r.status_code, 400, bad)
        for good in (1, 48, "23"):
            r = self.client.post("/api/receivers",
                                  json=reg(rid=f"p{good}", port=good))
            self.assertEqual(r.status_code, 200, (good, r.data))

    def test_bad_cidr_and_missing_fields_rejected(self):
        r = self.client.post("/api/receivers",
                             json=reg(cidr="not-a-cidr"))
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/receivers",
                             json={"group": "239.1.1.1"})
        self.assertEqual(r.status_code, 400)

    def test_same_group_and_id_is_upsert(self):
        self.rs.register(reg(rid=7, port=3, cidr="10.0.0.0/8"))
        out = self.rs.register(reg(rid=7, port=9, cidr="10.1.0.0/16"))
        self.assertFalse(out["created"])
        recs = self.rs.list_receivers("239.1.1.1")
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["port"], 9)
        self.assertEqual(recs[0]["cidr"], "10.1.0.0/16")

    # ---- narrow reads / affected writes ----

    def test_rereport_reads_one_detail_and_writes_affected(self):
        self.rs.register(reg(rid=1, port=1, cidr="10.0.0.0/8"))
        calls = {"get_receiver": 0}
        orig = self.svc.storage.get_receiver

        def counting(g, k):
            calls["get_receiver"] += 1
            return orig(g, k)

        self.svc.storage.get_receiver = counting
        out = self.rs.register(reg(rid=1, port=2, cidr="10.0.0.0/8"))
        self.assertEqual(calls["get_receiver"], 1)
        self.assertEqual(out["detail_reads"], 1)
        # same CIDR bucket + group total are the only affected summaries
        self.assertLessEqual(out["summary_writes"], 2)

        out2 = self.rs.register(reg(rid=1, port=2, cidr="192.168.0.0/16"))
        self.assertLessEqual(out2["summary_writes"], 2)

    def test_summary_each_port_has_two_counters(self):
        self.rs.register(reg(rid=1, port=3, mode="include"))
        self.rs.register(reg(rid=2, port=3, cidr="10.1.0.0/16",
                             mode="exclude"))
        rows = self.rs.list_summaries("239.1.1.1")
        self.assertTrue(rows)
        for row in rows:
            for port, pair in row["ports"].items():
                self.assertEqual(len(pair), 2)
                self.assertIsInstance(pair[0], int)

    # ---- forwarding semantics ----

    def _frame(self, source, group="239.1.1.1", rules=None):
        if rules is None:
            out = self.svc.trial_send(source, group)
        else:
            out = self.svc.trial_send(source, group, override_rules=rules)
        self.assertTrue(out["ok"], out)
        return out["frame"]

    def test_any_accepting_receiver_on_port_forwards_once(self):
        self.rs.register(reg(rid=1, port=3, cidr="10.0.0.0/8"))
        self.rs.register(reg(rid=2, port=3, cidr="10.1.0.0/16"))
        f = self._frame("10.2.2.2")
        self.assertEqual(f["required_ports"], ["3"])  # dedup by port

    def test_include_and_exclude_acceptance(self):
        self.rs.register(reg(rid=1, port=3, cidr="10.0.0.0/8",
                             mode="include"))
        self.rs.register(reg(rid=2, port=4, cidr="192.168.0.0/16",
                             mode="exclude"))
        self.assertEqual(self._frame("10.1.2.3")["required_ports"],
                         ["3", "4"])
        self.assertEqual(self._frame("192.168.1.5")["required_ports"], [])
        self.assertEqual(self._frame("8.8.8.8")["required_ports"], ["4"])

    def test_at_most_34_probes_and_misses_count(self):
        self.rs.register(reg(rid=1, port=1, cidr="10.0.0.0/8"))
        f = self._frame("8.8.8.8")
        self.assertLessEqual(f["summary_queries"], MAX_SUMMARY_LOOKUPS)
        self.assertEqual(f["summary_queries"], 34)
        self.assertGreater(f["summary_empty_queries"], 0)
        self.assertEqual(
            f["summary_queries"],
            f["summary_hits"] + f["summary_empty_queries"])

    def test_emptied_group_drops_unregistered_falls_back(self):
        self.rs.register(reg(rid=1, port=5))
        self.rs.leave("239.1.1.1", 1)
        f = self._frame("10.1.1.1")
        self.assertTrue(f["member_based"])
        self.assertEqual(f["required_ports"], [])
        self.assertEqual(f["actual_ports"], [])

        # A never-registered group uses the published listening table.
        out = self.svc.trial_send("198.51.100.77", "239.10.2.2")
        self.assertEqual(out["member_source"], "listening_fallback")
        self.assertEqual(out["frame"]["actual_ports"], ["1", "2", "3"])

    def test_hw_equality_gate(self):
        self.rs.register(reg(rid=1, port=4, cidr="8.8.8.0/24"))
        match_rule = [{"source": None, "group": "239.1.1.1",
                       "action": "ports", "ports": ["4"]}]
        f = self._frame("8.8.8.8", rules=match_rule)
        self.assertEqual(f["via"], "hardware")
        self.assertEqual(f["actual_ports"], ["4"])

        bad_rule = [{"source": None, "group": "239.1.1.1",
                     "action": "ports", "ports": ["9"]}]
        f = self._frame("8.8.8.8", rules=bad_rule)
        self.assertEqual(f["via"], "cpu")
        self.assertEqual(f["cpu_reason"], "port_mismatch")
        self.assertEqual(f["actual_ports"], ["4"])

        cpu_rule = [{"source": None, "group": "239.1.1.1",
                     "action": "cpu", "ports": []}]
        f = self._frame("8.8.8.8", rules=cpu_rule)
        self.assertEqual(f["via"], "cpu")
        self.assertEqual(f["cpu_reason"], "hw_action")

    # ---- atomic commit / restart ----

    def test_failed_save_keeps_last_commit(self):
        self.rs.register(reg(rid=1, port=1))
        with self.assertRaises(SaveError):
            self.rs.register(reg(rid=2, port=2),
                             simulate_save_fail=True)
        self.assertEqual(len(self.rs.list_receivers("239.1.1.1")), 1)
        # injection is one-shot: next write works
        self.rs.register(reg(rid=2, port=2))
        self.assertEqual(len(self.rs.list_receivers("239.1.1.1")), 2)

    def test_failed_save_via_api_flag(self):
        r = self.client.post("/api/receivers", json={
            **reg(rid=9, port=9), "simulate_save_fail": True})
        self.assertEqual(r.status_code, 500)
        self.assertEqual(self.client.get("/api/receivers").get_json()["count"],
                         0)

    def test_restart_keeps_registry(self):
        self.rs.register(reg(rid="A1", port=7, cidr="10.1.0.0/16"))
        self.app.extensions["drill_storage"].close()
        app2 = create_app({"TESTING": True, "DB_PATH": self.db,
                           "PUBLISH_DELAY": 0})
        try:
            items = app2.extensions["drill_service"].receivers.list_receivers()
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["port"], 7)
            self.assertEqual(items[0]["receiver_id"], "A1")
        finally:
            app2.extensions["drill_storage"].close()

    # ---- publish pairing ----

    def test_publish_pairs_frozen_state_and_versioned_send_uses_it(self):
        from app.examples import THREE_PORTS
        self.rs.register(reg(group="239.20.0.1", rid=1, port=11,
                             cidr="8.8.8.0/24"))
        result = self.svc.submit_drill(dict(THREE_PORTS))
        self.assertTrue(result["ok"], result)
        rev_id = result["revision_id"]
        snap = result["snapshot"]
        self.assertIsNotNone(snap["member_snapshot"])
        self.assertIn("239.20.0.1", snap["member_snapshot"]["groups"])

        # A post-publish change must not alter the stored pair.
        self.rs.register(reg(group="239.20.0.1", rid=2, port=12,
                             cidr="0.0.0.0/0"))
        out = self.svc.trial_send("8.8.8.8", "239.20.0.1",
                                  revision_id=rev_id)
        self.assertEqual(out["member_source"], "revision_pair")
        self.assertEqual(out["frame"]["required_ports"], ["11"])

        # Restart: versioned send still uses the persisted pair.
        self.app.extensions["drill_storage"].close()
        app2 = create_app({"TESTING": True, "DB_PATH": self.db,
                           "PUBLISH_DELAY": 0})
        try:
            out = app2.extensions["drill_service"].trial_send(
                "8.8.8.8", "239.20.0.1", revision_id=rev_id)
            self.assertEqual(out["frame"]["required_ports"], ["11"])
        finally:
            app2.extensions["drill_storage"].close()

    def test_publish_does_not_scan_receivers_or_summaries(self):
        from app.examples import THREE_PORTS
        self.rs.register(reg(rid=1, port=1))
        scanned = {"receivers": 0, "summaries": 0}
        s = self.svc.storage
        r1, r2 = s.list_receivers, s.list_summary_rows

        def wrap_recv(*a, **k):
            scanned["receivers"] += 1
            return r1(*a, **k)

        def wrap_sum(*a, **k):
            scanned["summaries"] += 1
            return r2(*a, **k)

        s.list_receivers = wrap_recv
        s.list_summary_rows = wrap_sum
        self.svc.submit_drill(dict(THREE_PORTS))
        self.assertEqual(scanned, {"receivers": 0, "summaries": 0})

    def test_publish_failure_keeps_old_version_and_committed_change(self):
        from app.examples import THREE_PORTS
        self.rs.register(reg(group="239.20.0.1", rid=1, port=11,
                             cidr="8.8.8.0/24"))
        payload = dict(THREE_PORTS)
        payload["simulate_fail"] = True
        result = self.svc.submit_drill(payload)
        self.assertFalse(result["ok"])
        active = self.svc.active_revision()
        self.assertEqual(active["version_no"], 1)
        # committed member change survives
        out = self.svc.trial_send("8.8.8.8", "239.20.0.1")
        self.assertTrue(out["frame"]["member_based"])
        self.assertEqual(out["frame"]["required_ports"], ["11"])

    def test_inline_member_send_endpoint(self):
        r = self.client.post("/api/evaluate-members", json={
            "source": "8.8.8.8", "group": "239.9.9.9",
            "receivers": [{"receiver_id": 1, "port": 2,
                            "cidr": "8.8.8.0/24", "mode": "include"}]})
        self.assertEqual(r.status_code, 200, r.data)
        f = r.get_json()["frame"]
        self.assertEqual(f["required_ports"], ["2"])
        self.assertEqual(f["via"], "cpu")


class BlockingPushMemberTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="rcv-conc-")
        self.db = os.path.join(self.tmp, "c.db")
        self.app = create_app({"TESTING": True, "DB_PATH": self.db,
                               "PUBLISH_DELAY": 0})
        self.client = self.app.test_client()
        self.svc = self.app.extensions["drill_service"]

        class Blocking:
            def __init__(self):
                self.entered = threading.Event()
                self.release = threading.Event()
                self.seen_commit = "unset"

            def push(self, snapshot, *, simulate_fail=False):
                self.seen_commit = snapshot.get("member_commit_id")
                self.entered.set()
                if not self.release.wait(timeout=5):
                    raise RuntimeError("release timeout")
                return {"transaction": "x",
                        "entry_count": len(snapshot["rules"])}

        self.blocking = Blocking()
        self.svc.publisher = self.blocking

    def tearDown(self):
        self.blocking.release.set()
        self.app.extensions["drill_storage"].close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_reregister_and_send_while_push_blocked(self):
        from app.examples import THREE_PORTS
        box = {}
        t = threading.Thread(
            target=lambda: box.update(r=self.svc.submit_drill(
                dict(THREE_PORTS))))
        t.start()
        self.assertTrue(self.blocking.entered.wait(2))
        self.assertIsNone(self.blocking.seen_commit)

        # Re-report is not blocked by the publish lock.
        r = self.client.post("/api/receivers", json=reg(
            group="239.20.0.1", rid=9, port=11, cidr="8.8.8.0/24"))
        self.assertEqual(r.status_code, 200)

        # Current send uses installed v1 rules + latest committed members.
        r = self.client.post("/api/send", json={
            "source": "8.8.8.8", "group": "239.20.0.1"})
        self.assertEqual(r.status_code, 200)
        body = r.get_json()
        self.assertEqual(body["version"], 1)
        self.assertTrue(body["frame"]["member_based"])
        self.assertEqual(body["frame"]["required_ports"], ["11"])

        self.blocking.release.set()
        t.join(timeout=3)
        self.assertFalse(t.is_alive())
        self.assertTrue(box["r"]["ok"])


if __name__ == "__main__":
    unittest.main()
