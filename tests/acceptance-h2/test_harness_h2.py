# SPDX-License-Identifier: Apache-2.0
"""Tests of the H2 acceptance harness itself (stdlib only; no Windows, phone or GPU; by default loopback only).

Run with:  python3 -m unittest discover -s tests/acceptance-h2
or, from the repository root, as part of:  uv run --project sdk/python --no-sync pytest -q

The tests that start the product's binaries (a real hub and real test devices on loopback) run only with
``P2PC_ACCEPTANCE_NET=1``: their iroh endpoints look names up, at public DNS-over-HTTPS resolvers when there is no local
resolver. With it, they are skipped, with the command that builds them, when ``target/debug`` does not hold them.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shlex
import sys
import tempfile
import types
import unittest
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import h2context  # noqa: E402
import h2core  # noqa: E402
import h2criteria  # noqa: E402
import h2local  # noqa: E402
import h2manual  # noqa: E402
import h2record  # noqa: E402
import h2report  # noqa: E402
import h2runner  # noqa: E402
import h2si  # noqa: E402

REPO = HERE.parents[1]
SPEC_H2 = REPO / "docs" / "specs" / "H2-desktop-app.md"

# Fake secrets, built at run time so that no secret-looking literal sits in the repository.
FAKE_KEY = "p2pc_sk_" + "abcdefghijkl" + "_" + "q" * 52
FAKE_JOIN = "p2pc_join_" + "MFRGGZDFMZTWQ2LK" * 4
FAKE_PAIR = "p2pc_pair_" + "MFRGGZDFMZTWQ2LK" * 5
FAKE_INVITE = "p2pc_inv_" + "MFRGGZDFMZTWQ2LK" * 6
# Addresses outside the documentation ranges, which the privacy checks must refuse; built at run time as well, so that
# no such address sits in the repository (CONTRIBUTING, hard rule 7).
PRIVATE_V4 = ".".join(("192", "168", "1", "20"))
OTHER_V4 = ".".join(("10", "1", "2", "3"))


class StatusRules(unittest.TestCase):
    def test_manual_is_never_a_pass(self):
        self.assertEqual(h2core.aggregate([h2core.PASS, h2core.MANUAL]), h2core.MANUAL)
        self.assertEqual(h2core.aggregate([h2core.MANUAL]), h2core.MANUAL)

    def test_skip_is_never_a_pass_either(self):
        self.assertEqual(h2core.aggregate([h2core.PASS, h2core.SKIP]), h2core.SKIP)

    def test_precedence_is_fail_then_skip_then_manual_then_pass(self):
        self.assertEqual(h2core.aggregate([h2core.PASS, h2core.MANUAL, h2core.SKIP, h2core.FAIL]), h2core.FAIL)
        self.assertEqual(h2core.aggregate([h2core.PASS, h2core.MANUAL, h2core.SKIP]), h2core.SKIP)
        self.assertEqual(h2core.aggregate([h2core.MANUAL, h2core.PASS]), h2core.MANUAL)
        self.assertEqual(h2core.aggregate([h2core.PASS, h2core.PASS]), h2core.PASS)

    def test_no_evidence_is_not_a_pass(self):
        self.assertEqual(h2core.aggregate([]), h2core.FAIL)

    def test_unknown_status_is_refused(self):
        with self.assertRaises(ValueError):
            h2core.aggregate(["blocked"])

    def test_the_summary_counts_each_status_apart(self):
        results = []
        for status in (h2core.PASS, h2core.MANUAL, h2core.MANUAL, h2core.SKIP):
            r = h2core.Result("AC-H2-1", "x")
            r.add_check("c", status, "" if status == h2core.PASS else "why")
            results.append(r)
        self.assertEqual(
            h2core.summarize(results),
            {h2core.PASS: 1, h2core.FAIL: 0, h2core.SKIP: 1, h2core.MANUAL: 2},
        )

    def test_overall_exit_code(self):
        def res(status):
            r = h2core.Result("AC-H2-1", "x")
            r.add_check("c", status, "" if status == h2core.PASS else "why")
            return r

        self.assertEqual(h2core.exit_code([res(h2core.PASS)], strict=False), 0)
        self.assertEqual(h2core.exit_code([res(h2core.PASS), res(h2core.MANUAL)], strict=False), 0)
        self.assertEqual(h2core.exit_code([res(h2core.PASS), res(h2core.SKIP)], strict=False), 0)
        self.assertEqual(h2core.exit_code([res(h2core.PASS), res(h2core.FAIL)], strict=False), 1)
        # The release gate: anything but an all-pass is a failure, manual criteria not run included.
        self.assertEqual(h2core.exit_code([res(h2core.PASS), res(h2core.MANUAL)], strict=True), 1)
        self.assertEqual(h2core.exit_code([res(h2core.PASS), res(h2core.SKIP)], strict=True), 1)
        self.assertEqual(h2core.exit_code([res(h2core.PASS)], strict=True), 0)
        self.assertEqual(h2core.exit_code([], strict=True), 1)


class ResultAndChecks(unittest.TestCase):
    def test_a_check_that_raises_nothing_passes(self):
        r = h2core.Result("AC-H2-7", "Revocation")
        with r.check("ok"):
            pass
        self.assertEqual(r.status, h2core.PASS)
        self.assertEqual(r.checks[0].reason, "")

    def test_skip_manual_and_failure_exceptions_set_the_status(self):
        r = h2core.Result("AC-H2-7", "Revocation")
        with r.check("skipped"):
            raise h2core.Skipped("no binaries")
        with r.check("by hand"):
            raise h2core.Manual("manual: not run")
        with r.check("failed"):
            raise h2core.CheckFailed("closed after 7 s")
        with r.check("crashed"):
            raise KeyError("boom")
        statuses = {c.name: (c.status, c.reason) for c in r.checks}
        self.assertEqual(statuses["skipped"], (h2core.SKIP, "no binaries"))
        self.assertEqual(statuses["by hand"], (h2core.MANUAL, "manual: not run"))
        self.assertEqual(statuses["failed"], (h2core.FAIL, "closed after 7 s"))
        self.assertEqual(statuses["crashed"][0], h2core.FAIL)
        self.assertIn("KeyError", statuses["crashed"][1])
        self.assertEqual(r.status, h2core.FAIL)

    def test_require_raises_a_failure_with_the_message(self):
        r = h2core.Result("AC-H2-7", "Revocation")
        with r.check("c") as c:
            c.require(True, "never shown")
            c.require(False, "the device was not refused")
        self.assertEqual((r.checks[0].status, r.checks[0].reason), (h2core.FAIL, "the device was not refused"))

    def test_a_dependent_check_is_skipped_unless_its_dependency_passed(self):
        r = h2core.Result("AC-H2-7", "Revocation")
        with r.check("setup") as c:
            c.require(False, "the hub did not start")
        with r.check("after") as c:
            c.needs("setup")
            raise AssertionError("must not run")
        with r.check("by hand"):
            raise h2core.Manual("manual: not run")
        with r.check("after the manual one") as c:
            c.needs("by hand")
        after = {c.name: c for c in r.checks}
        self.assertEqual(after["after"].status, h2core.SKIP)
        self.assertIn("'setup' failed", after["after"].reason)
        self.assertEqual(after["after the manual one"].status, h2core.SKIP)
        self.assertIn("'by hand'", after["after the manual one"].reason)

    def test_an_unknown_dependency_is_a_harness_bug(self):
        r = h2core.Result("AC-H2-7", "Revocation")
        with r.check("c") as c:
            c.needs("nothing of that name")
        self.assertEqual(r.checks[0].status, h2core.FAIL)
        self.assertIn("harness bug", r.checks[0].reason)

    def test_keyboard_interrupt_is_recorded_and_not_swallowed(self):
        r = h2core.Result("AC-H2-7", "Revocation")
        with self.assertRaises(KeyboardInterrupt):
            with r.check("c"):
                raise KeyboardInterrupt
        self.assertEqual(r.checks[0].status, h2core.FAIL)
        self.assertIn("interrupted", r.checks[0].reason)

    def test_timings_and_evidence_are_kept(self):
        r = h2core.Result("AC-H2-7", "Revocation")
        with r.check("c") as c:
            c.timing("closed_after_s", 0.004)
            c.evidence["exit_code"] = 3
        self.assertEqual(r.checks[0].timings, {"closed_after_s": 0.004})
        self.assertEqual(r.checks[0].evidence, {"exit_code": 3})

    def test_a_result_without_checks_fails(self):
        self.assertEqual(h2core.Result("AC-H2-7", "Revocation").status, h2core.FAIL)

    def test_a_check_that_is_not_a_pass_needs_a_reason(self):
        r = h2core.Result("AC-H2-7", "Revocation")
        with self.assertRaises(ValueError):
            r.add_check("c", h2core.MANUAL)
        with self.assertRaises(ValueError):
            r.add_check("c", "blocked", "why")

    def test_steps_recorded_during_a_check_belong_to_that_check(self):
        r = h2core.Result("AC-H2-7", "Revocation")
        outside = h2core.Step(label="before", command="true", exit_code=0)
        r.record_step(outside)
        with r.check("c"):
            r.record_step(h2core.Step(label="inside", command="true", exit_code=0))
        self.assertEqual([s.label for s in r.checks[0].steps], ["inside"])
        self.assertEqual([s.label for s in r.loose_steps], ["before"])

    def test_the_reason_of_a_result_names_each_check_that_did_not_pass(self):
        r = h2core.Result("AC-H2-7", "Revocation")
        r.add_check("scripted", h2core.PASS)
        r.add_check("mid-chat on the phone (manual)", h2core.MANUAL, "manual: not run")
        self.assertEqual(r.reason, "mid-chat on the phone (manual): manual: not run")


class Redaction(unittest.TestCase):
    def test_keys_tokens_tickets_and_invites_are_redacted(self):
        text = f"key {FAKE_KEY} token {FAKE_JOIN} ticket {FAKE_PAIR} invite {FAKE_INVITE} end"
        out = h2core.redact(text)
        for secret in (FAKE_KEY, FAKE_JOIN, FAKE_PAIR, FAKE_INVITE):
            self.assertNotIn(secret, out)
        self.assertEqual(out.count(h2core.REDACTED), 4)
        self.assertTrue(out.endswith(" end"))

    def test_a_pairing_url_keeps_its_origin_and_loses_its_fragment(self):
        out = h2core.redact(f"https://web.example.invalid/pair#{FAKE_PAIR}")
        self.assertEqual(out, f"https://web.example.invalid/pair#{h2core.REDACTED}")

    def test_a_server_address_is_not_a_secret(self):
        self.assertEqual(h2core.redact("p2pc_srv_ABCDEF"), "p2pc_srv_ABCDEF")

    def test_literal_secrets_registered_at_run_time_are_redacted(self):
        redactor = h2core.Redactor()
        redactor.add_secret("short")  # too short to be a secret: never redacted, so text stays readable
        redactor.add_secret("0123456789abcdef-literal")
        self.assertEqual(redactor.redact("a 0123456789abcdef-literal and short"), f"a {h2core.REDACTED} and short")

    def test_redact_object_walks_keys_and_values_but_keeps_types(self):
        obj = {"k": [FAKE_KEY, 3, None, True], FAKE_PAIR: {"n": 1.5}}
        out = h2core.redact_object(obj)
        self.assertEqual(out, {"k": [h2core.REDACTED, 3, None, True], h2core.REDACTED: {"n": 1.5}})

    def test_a_step_never_keeps_a_secret(self):
        step = h2core.Step(
            label=f"pair with {FAKE_PAIR}",
            command=["p2pc-device-test-client", "--label", FAKE_KEY],
            exit_code=0,
            stdout=f"out {FAKE_INVITE}",
            stderr=f"err {FAKE_JOIN}",
        )
        text = repr(step.to_dict())
        for secret in (FAKE_KEY, FAKE_JOIN, FAKE_PAIR, FAKE_INVITE):
            self.assertNotIn(secret, text)

    def test_an_excerpt_keeps_head_and_tail_and_cannot_cut_a_secret_in_half(self):
        long = "head " + "x" * 5000 + f" {FAKE_KEY} tail"
        out = h2core.excerpt(h2core.redact(long), 200)
        self.assertLessEqual(len(out), 260)
        self.assertTrue(out.startswith("head "))
        self.assertTrue(out.endswith(" tail"))
        self.assertNotIn("qqqq", out)

    def test_terminal_colours_are_stripped(self):
        self.assertEqual(h2core.strip_ansi("\x1b[32mINFO\x1b[0m ok"), "INFO ok")


# --------------------------------------------------------------------------------------------------------------
# Manual protocols and the result sheet
# --------------------------------------------------------------------------------------------------------------

M = h2manual.Measure


def _protocol(**over) -> h2manual.Protocol:
    fields = dict(
        key="clean-vm",
        title="Install on the clean VM",
        lab=("the clean Windows 11 VM",),
        steps=("Start the installer.", "Stop the clock at 'Your cloud is ready'."),
        measures=(
            M("time_to_ready_s", "Install to ready, reboot excluded", "seconds", max=300),
            M("reboots", "Reboots", "count", max=1),
            M("ready_screen", "The Ready screen appeared", "yes_no", expect=True),
            M("first_token_s", "First token", "seconds", max=3, hypothesis=True, optional=True),
        ),
    )
    fields.update(over)
    return h2manual.Protocol(**fields)


def _entry(**values) -> dict:
    base = {"time_to_ready_s": 280, "reboots": 1, "ready_screen": True}
    base.update(values)
    return {"date": "2026-12-20", "tester": "a maintainer", "lab": "the clean VM", "values": base, "notes": ""}


def _fake_module(ident="AC-H2-1", protocols=None):
    return types.SimpleNamespace(ID=ident, TITLE="Install", PROTOCOLS=tuple(protocols or (_protocol(),)))


class Measures(unittest.TestCase):
    def test_a_number_at_or_under_its_maximum_holds(self):
        m = M("t", "Time", "seconds", max=300)
        self.assertIsNone(m.judge(300))
        self.assertIsNone(m.judge(12.5))
        self.assertIn("above the limit of 300 s", m.judge(300.5))

    def test_a_minimum_and_a_count(self):
        self.assertIn("below the minimum of 20", M("n", "Messages", "count", min=20).judge(19))
        self.assertIsNone(M("n", "Messages", "count", min=20).judge(20))

    def test_a_yes_no_needs_its_expected_answer(self):
        m = M("ok", "It worked", "yes_no", expect=True)
        self.assertIsNone(m.judge(True))
        self.assertIn("expected yes", m.judge(False))

    def test_a_missed_hypothesis_says_so(self):
        reason = M("t", "First token", "seconds", max=3, hypothesis=True).judge(4)
        self.assertIn("(H)", reason)

    def test_types_are_checked_and_a_boolean_is_not_a_number(self):
        secs = M("t", "Time", "seconds", max=300)
        self.assertIsNone(secs.type_problem(10))
        self.assertIsNotNone(secs.type_problem(True))
        self.assertIsNotNone(secs.type_problem("10"))
        self.assertIsNotNone(secs.type_problem(-1))
        count = M("n", "Count", "count", max=1)
        self.assertIsNotNone(count.type_problem(1.5))
        self.assertIsNone(count.type_problem(0))
        self.assertIsNotNone(M("y", "Yes", "yes_no", expect=True).type_problem("yes"))
        self.assertIsNotNone(M("x", "Text", "text").type_problem(""))

    def test_a_measure_refuses_an_inconsistent_definition(self):
        with self.assertRaises(ValueError):
            M("Bad-Key", "x", "seconds")
        with self.assertRaises(ValueError):
            M("x", "x", "minutes")
        with self.assertRaises(ValueError):
            M("x", "x", "yes_no")  # a yes/no needs the answer that passes
        with self.assertRaises(ValueError):
            M("x", "x", "seconds", expect=True)

    def test_the_threshold_reads_like_the_spec(self):
        self.assertEqual(M("t", "x", "seconds", max=300).threshold_text(), "≤ 300 s")
        self.assertEqual(M("t", "x", "seconds", max=3, hypothesis=True).threshold_text(), "≤ 3 s (H)")
        self.assertEqual(M("n", "x", "count", min=20).threshold_text(), "≥ 20")
        self.assertEqual(M("y", "x", "yes_no", expect=False).threshold_text(), "no")
        self.assertEqual(M("x", "x", "text").threshold_text(), "recorded")


class Protocols(unittest.TestCase):
    def test_measure_keys_are_unique_in_a_protocol(self):
        with self.assertRaises(ValueError):
            _protocol(measures=(M("a", "x", "count"), M("a", "y", "count")))

    def test_a_protocol_needs_steps_and_measures(self):
        with self.assertRaises(ValueError):
            _protocol(steps=())
        with self.assertRaises(ValueError):
            _protocol(measures=())
        with self.assertRaises(ValueError):
            _protocol(key="Not Kebab")

    def test_a_step_with_a_code_block_stays_inside_its_list_item(self):
        step = "In PowerShell:\n\n```powershell\n@'\n[iroh]\n'@ | tee -a x\n```"
        steps = tuple(f"Step {i}." for i in range(1, 10)) + (step,)
        mod = types.SimpleNamespace(ID="AC-H2-0")
        lines = h2manual.protocol_markdown(mod, _protocol(steps=steps))
        start = lines.index("10. In PowerShell:")
        # Continuation lines are indented to the item's text ("10. " is four wide); an empty line stays empty.
        self.assertEqual(
            lines[start : start + 7],
            ["10. In PowerShell:", "", "    ```powershell", "    @'", "    [iroh]", "    '@ | tee -a x", "    ```"],
        )


class Evaluation(unittest.TestCase):
    def test_nothing_recorded_is_manual_not_run(self):
        verdict = h2manual.evaluate(_protocol(), None)
        self.assertEqual((verdict.status, verdict.reason), (h2core.MANUAL, h2core.NOT_RUN))

    def test_a_missing_value_is_incomplete_never_a_pass(self):
        entry = _entry()
        entry["values"]["reboots"] = None
        verdict = h2manual.evaluate(_protocol(), entry)
        self.assertEqual(verdict.status, h2core.MANUAL)
        self.assertIn("incomplete", verdict.reason)
        self.assertIn("reboots", verdict.reason)

    def test_a_record_needs_its_date_and_tester(self):
        entry = _entry()
        entry["tester"] = None
        verdict = h2manual.evaluate(_protocol(), entry)
        self.assertEqual(verdict.status, h2core.MANUAL)
        self.assertIn("tester", verdict.reason)

    def test_values_within_their_thresholds_pass_and_an_optional_one_may_be_absent(self):
        verdict = h2manual.evaluate(_protocol(), _entry())
        self.assertEqual(verdict.status, h2core.PASS, verdict.reason)

    def test_a_value_beyond_its_threshold_fails_and_names_it(self):
        verdict = h2manual.evaluate(_protocol(), _entry(time_to_ready_s=412, first_token_s=5))
        self.assertEqual(verdict.status, h2core.FAIL)
        self.assertIn("time_to_ready_s = 412", verdict.reason)
        self.assertIn("first_token_s = 5", verdict.reason)
        self.assertIn("(H)", verdict.reason)

    def test_add_checks_adds_one_manual_check_per_protocol(self):
        mod = _fake_module(protocols=(_protocol(), _protocol(key="with-wsl", title="Install with WSL present")))
        sheet = h2manual.Sheet(
            data={"kind": h2manual.SHEET_KIND, "schema": 1, "criteria": {"AC-H2-1": {"clean-vm": _entry()}}},
            name="sheet.json",
            sha256="0" * 64,
            directory=None,
        )
        res = h2core.Result("AC-H2-1", "Install")
        h2manual.add_checks(res, mod, sheet)
        by_name = {c.name: c for c in res.checks}
        self.assertEqual(by_name["Install on the clean VM (manual)"].status, h2core.PASS)
        self.assertEqual(by_name["Install with WSL present (manual)"].status, h2core.MANUAL)
        self.assertEqual(by_name["Install with WSL present (manual)"].reason, h2core.NOT_RUN)
        self.assertEqual(by_name["Install on the clean VM (manual)"].evidence["sheet"], "sheet.json")
        self.assertEqual(res.status, h2core.MANUAL)

    def test_without_a_sheet_every_protocol_is_manual_not_run(self):
        res = h2core.Result("AC-H2-1", "Install")
        h2manual.add_checks(res, _fake_module(), None)
        self.assertEqual([(c.status, c.reason) for c in res.checks], [(h2core.MANUAL, h2core.NOT_RUN)])


class EvidenceFiles(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        (self.dir / "evidence").mkdir()
        self.report = self.dir / "evidence" / "pentest.md"
        self.report.write_text("no critical issue\n", encoding="utf-8")
        self.digest = hashlib.sha256(self.report.read_bytes()).hexdigest()
        self.protocol = _protocol(
            key="pentest",
            measures=(M("report", "The pentest report", "file"), M("critical_issues", "Critical issues", "count", max=0)),
        )

    def tearDown(self):
        self.tmp.cleanup()

    def _entry(self, path="evidence/pentest.md", digest=None):
        return {
            "date": "2026-12-20",
            "tester": "a maintainer",
            "lab": "",
            "values": {"report": {"path": path, "sha256": digest or self.digest}, "critical_issues": 0},
            "notes": "",
        }

    def test_a_file_whose_hash_matches_passes(self):
        verdict = h2manual.evaluate(self.protocol, self._entry(), sheet_dir=self.dir)
        self.assertEqual(verdict.status, h2core.PASS, verdict.reason)

    def test_a_file_whose_hash_differs_fails(self):
        verdict = h2manual.evaluate(self.protocol, self._entry(digest="1" * 64), sheet_dir=self.dir)
        self.assertEqual(verdict.status, h2core.FAIL)
        self.assertIn("sha256", verdict.reason)

    def test_a_file_value_must_be_a_relative_path_inside_the_sheet_folder_with_a_sha256(self):
        m = self.protocol.measures[0]
        self.assertIsNone(m.type_problem({"path": "evidence/pentest.md", "sha256": self.digest}))
        for bad in (
            {"path": "../outside.md", "sha256": self.digest},
            {"path": "/abs/outside.md", "sha256": self.digest},
            {"path": "evidence/pentest.md", "sha256": "xyz"},
            {"path": "evidence/pentest.md"},
            "evidence/pentest.md",
        ):
            self.assertIsNotNone(m.type_problem(bad), bad)


class Privacy(unittest.TestCase):
    def test_private_data_is_found(self):
        for text in (
            "contact someone@example.org",
            f"the hub at {PRIVATE_V4}",
            "the node at fe80::1c2:3ff:fe4d:5e6f",
            "logs in /home/someone/p2pc",
            r"C:\Users\someone\AppData\Local\P2PC",
            f"ticket {FAKE_PAIR}",
        ):
            self.assertTrue(h2manual.privacy_problems(text), text)

    def test_documentation_addresses_loopback_and_placeholders_are_fine(self):
        for text in (
            "the hub's REST at 127.0.0.1:7477",
            "a LAN machine at 192.0.2.10 and 198.51.100.7 and 203.0.113.5",
            "2001:db8::10 and ::1",
            r"%LOCALAPPDATA%\P2PC and C:\Users\<user>\AppData",
            "/home/<user>/p2pc",
            "Windows 11 build 10.0.26100.1 at 14:44:46 with Ollama 0.40.16",
            "relay.example.invalid",
        ):
            self.assertEqual(h2manual.privacy_problems(text), [], text)


class Sheets(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.mods = [_fake_module()]

    def tearDown(self):
        self.tmp.cleanup()

    def test_the_template_lists_every_protocol_and_validates_as_not_run(self):
        sheet = h2manual.template(self.mods)
        self.assertEqual(sheet["kind"], h2manual.SHEET_KIND)
        entry = sheet["criteria"]["AC-H2-1"]["clean-vm"]
        self.assertEqual(set(entry["values"]), {"time_to_ready_s", "reboots", "ready_screen", "first_token_s"})
        self.assertTrue(all(v is None for v in entry["values"].values()))
        self.assertEqual(h2manual.validate(sheet, self.mods), [])
        verdict = h2manual.evaluate(self.mods[0].PROTOCOLS[0], entry)
        self.assertEqual((verdict.status, verdict.reason), (h2core.MANUAL, h2core.NOT_RUN))
        # The lab written down in advance is not a run yet; one value is.
        entry["lab"] = "the clean VM, snapshot of 2026-12-01"
        self.assertEqual(h2manual.evaluate(self.mods[0].PROTOCOLS[0], entry).reason, h2core.NOT_RUN)
        entry["values"]["reboots"] = 0
        self.assertIn("incomplete", h2manual.evaluate(self.mods[0].PROTOCOLS[0], entry).reason)

    def test_unknown_names_wrong_types_and_private_data_are_problems(self):
        sheet = h2manual.template(self.mods)
        sheet["criteria"]["AC-H2-99"] = {}
        sheet["criteria"]["AC-H2-1"]["no-such-protocol"] = _entry()
        entry = sheet["criteria"]["AC-H2-1"]["clean-vm"]
        entry["values"]["reboots"] = "one"
        entry["values"]["no_such_measure"] = 1
        entry["notes"] = "ask someone@example.org"
        problems = "\n".join(h2manual.validate(sheet, self.mods))
        for needle in ("AC-H2-99", "no-such-protocol", "reboots", "no_such_measure", "email"):
            self.assertIn(needle, problems)

    def test_a_problem_never_echoes_a_secret(self):
        sheet = h2manual.template(self.mods)
        sheet["criteria"]["AC-H2-1"]["clean-vm"]["notes"] = f"pasted {FAKE_PAIR} by mistake"
        problems = "\n".join(h2manual.validate(sheet, self.mods))
        self.assertIn("secret", problems)
        self.assertNotIn(FAKE_PAIR, problems)

    def test_load_reads_a_valid_sheet_with_its_hash_and_refuses_an_invalid_one(self):
        path = self.dir / "results.json"
        text = json.dumps(h2manual.template(self.mods))
        path.write_text(text, encoding="utf-8")
        sheet = h2manual.load_sheet(path, self.mods)
        self.assertEqual(sheet.name, "results.json")
        self.assertEqual(sheet.sha256, hashlib.sha256(text.encode()).hexdigest())
        path.write_text("{not json", encoding="utf-8")
        with self.assertRaises(h2manual.SheetError):
            h2manual.load_sheet(path, self.mods)
        path.write_text(json.dumps({"kind": "something else"}), encoding="utf-8")
        with self.assertRaises(h2manual.SheetError):
            h2manual.load_sheet(path, self.mods)


class Recorder(unittest.TestCase):
    """``record.py``: a tester fills the sheet in from the command line, and the checklist stays generated."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.sheet = self.dir / "sheet.json"
        recording = M("recording", "Screen recording", "file", optional=True)
        self.mods = [_fake_module(protocols=(_protocol(measures=_protocol().measures + (recording,)),))]

    def _run(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        code = h2record.main(list(argv), modules=self.mods, out=out, err=err, today=date(2026, 12, 20))
        return code, out.getvalue(), err.getvalue()

    def _data(self) -> dict:
        return json.loads(self.sheet.read_text(encoding="utf-8"))

    def test_values_are_read_as_their_measure_s_kind(self):
        p = self.mods[0].PROTOCOLS[0]
        parse = lambda key, text: h2record.parse_value(p.measure(key), text, self.dir)  # noqa: E731
        self.assertEqual((parse("time_to_ready_s", "74"), parse("time_to_ready_s", "74.5")), (74, 74.5))
        self.assertEqual(parse("reboots", "1"), 1)
        self.assertEqual((parse("ready_screen", "yes"), parse("ready_screen", "No")), (True, False))
        for key, bad in (("reboots", "1.5"), ("reboots", "one"), ("ready_screen", "maybe"), ("time_to_ready_s", "-3")):
            with self.assertRaises(ValueError, msg=f"{key}={bad}"):
                parse(key, bad)
        (self.dir / "run.mp4").write_bytes(b"video")
        self.assertEqual(
            parse("recording", "run.mp4"), {"path": "run.mp4", "sha256": hashlib.sha256(b"video").hexdigest()}
        )
        outside = self.dir.parent / f"{self.dir.name}-outside.mp4"
        outside.write_bytes(b"x")
        self.addCleanup(outside.unlink)
        for bad in ("missing.mp4", f"../{outside.name}", str(outside)):
            with self.assertRaises(ValueError, msg=bad):
                parse("recording", bad)

    def test_template_set_and_check(self):
        self.assertEqual(self._run("template", str(self.sheet), "--release", "0.2.0-beta.1")[0], 0)
        self.assertEqual(self._data()["release"], "0.2.0-beta.1")
        code, out, _ = self._run("check", str(self.sheet))
        self.assertEqual((code, out.strip()), (0, "AC-H2-1 clean-vm: manual: not run"))

        code, _, err = self._run(
            "set", str(self.sheet), "ac-h2-1", "clean-vm", "time_to_ready_s=241", "reboots=0", "--tester", "a maintainer"
        )
        self.assertEqual((code, err), (0, ""))
        entry = self._data()["criteria"]["AC-H2-1"]["clean-vm"]
        self.assertEqual((entry["date"], entry["tester"]), ("2026-12-20", "a maintainer"))
        self.assertEqual(entry["values"]["time_to_ready_s"], 241)
        code, out, _ = self._run("check", str(self.sheet))
        self.assertEqual(code, 0)
        self.assertIn("AC-H2-1 clean-vm: manual: incomplete: missing ready_screen", out)

        self.assertEqual(self._run("set", str(self.sheet), "AC-H2-1", "clean-vm", "ready_screen=yes")[0], 0)
        self.assertEqual(self._run("check", str(self.sheet))[1].strip(), "AC-H2-1 clean-vm: pass")

        self.assertEqual(self._run("set", str(self.sheet), "AC-H2-1", "clean-vm", "time_to_ready_s=320")[0], 0)
        code, out, _ = self._run("check", str(self.sheet))
        self.assertEqual(code, 1)
        self.assertIn("fail: time_to_ready_s = 320 s, above the limit of 300 s", out)

    def test_set_refuses_what_the_sheet_must_not_hold_and_leaves_the_file_alone(self):
        self._run("template", str(self.sheet))
        before = self.sheet.read_bytes()
        cases = (
            (("AC-H2-1", "clean-vm", "--notes", "ask someone@example.org"), "email"),
            (("AC-H2-1", "clean-vm", "--notes", f"pasted {FAKE_PAIR}"), "secret"),
            (("AC-H2-1", "clean-vm", "speed=3"), "no such measure 'speed'"),
            (("AC-H2-1", "no-such", "reboots=0"), "no such protocol"),
            (("AC-H2-9", "clean-vm", "reboots=0"), "no criterion AC-H2-9"),
            (("AC-H2-1", "clean-vm", "reboots"), "key=value"),
            (("AC-H2-1", "clean-vm", "--date", "20.12.2026"), "YYYY-MM-DD"),
        )
        for args, needle in cases:
            code, _, err = self._run("set", str(self.sheet), *args)
            self.assertEqual(code, 2, args)
            self.assertIn(needle, err, args)
            self.assertNotIn(FAKE_PAIR, err)
            self.assertEqual(self.sheet.read_bytes(), before, args)

    def test_template_refuses_to_overwrite_a_sheet(self):
        self._run("template", str(self.sheet))
        self._run("set", str(self.sheet), "AC-H2-1", "clean-vm", "reboots=0")
        before = self.sheet.read_bytes()
        code, _, err = self._run("template", str(self.sheet))
        self.assertEqual(code, 2)
        self.assertIn("exists", err)
        self.assertEqual(self.sheet.read_bytes(), before)

    def test_check_of_an_invalid_sheet_lists_its_problems(self):
        self.sheet.write_text(json.dumps({"kind": "something else"}), encoding="utf-8")
        code, _, err = self._run("check", str(self.sheet))
        self.assertEqual(code, 2)
        self.assertIn('"kind" must be', err)

    def test_steps_print_one_protocol_and_the_checklist_detects_a_stale_file(self):
        code, out, _ = self._run("steps", "ac-h2-1")
        self.assertEqual(code, 0)
        self.assertIn("### AC-H2-1 · Install on the clean VM", out)
        manual = self.dir / "MANUAL.md"
        self.assertEqual(self._run("checklist", "--write", str(manual))[0], 0)
        self.assertEqual(self._run("checklist", "--check", str(manual))[0], 0)
        manual.write_text(manual.read_text(encoding="utf-8") + "edited\n", encoding="utf-8")
        code, _, err = self._run("checklist", "--check", str(manual))
        self.assertEqual(code, 1)
        self.assertIn("record.py checklist --write", err)

    def test_the_committed_checklist_is_the_generated_one(self):
        committed = (HERE / "MANUAL.md").read_text(encoding="utf-8")
        self.assertEqual(committed, h2manual.checklist_markdown(h2criteria.load_all()), "run record.py checklist --write")


# --------------------------------------------------------------------------------------------------------------
# The report
# --------------------------------------------------------------------------------------------------------------


def _results() -> list[h2core.Result]:
    a = h2core.Result("AC-H2-7", "Revocation")
    a.add_check("scripted revocation", h2core.PASS)
    a.add_check("mid-chat on the phone (manual)", h2core.MANUAL, h2core.NOT_RUN)
    b = h2core.Result("AC-H2-11", "Security")
    b.add_check("headers", h2core.SKIP, "no --web-url")
    return [b.finish(), a.finish()]


def _report(results=None, **over) -> dict:
    fields = dict(
        run_id="20261205T120000Z",
        started_at="2026-12-05T12:00:00Z",
        finished_at="2026-12-05T12:01:00Z",
        git_commit="abc123",
        strict=False,
        options={"sheet": None, "relays": [], "web_url": None},
    )
    fields.update(over)
    return h2report.build_report(results if results is not None else _results(), **fields)


class Report(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_criteria_are_in_spec_order_and_only_an_all_pass_run_is_accepted(self):
        rep = _report()
        self.assertEqual([c["id"] for c in rep["criteria"]], ["AC-H2-7", "AC-H2-11"])
        self.assertFalse(rep["summary"]["accepted"])
        ok = h2core.Result("AC-H2-7", "Revocation")
        ok.add_check("c", h2core.PASS)
        self.assertTrue(_report([ok.finish()])["summary"]["accepted"])
        self.assertFalse(_report([ok], interrupted=True)["summary"]["accepted"])

    def test_the_markdown_says_manual_not_run_and_never_calls_it_passed(self):
        md = h2report.render_markdown(_report())
        self.assertIn("manual: not run", md)
        self.assertIn("| AC-H2-7 | Revocation | manual |", md)
        self.assertIn("not accepted", md)

    def test_a_report_with_a_secret_is_never_written(self):
        res = h2core.Result("AC-H2-7", "Revocation")
        res.add_check("c", h2core.FAIL, "boom")
        rep = _report([res])
        rep["criteria"][0]["reason"] = f"leaked {FAKE_PAIR}"  # bypass the redaction of build_report
        run_dir = self.dir / "run"
        run_dir.mkdir()
        with self.assertRaises(RuntimeError):
            h2report.write_into(run_dir, rep, redact=False)
        self.assertEqual(list(run_dir.iterdir()), [])

    def test_paths_of_this_machine_and_its_addresses_are_scrubbed(self):
        home = str(Path.home())
        res = h2core.Result("AC-H2-7", "Revocation")
        with res.check("c"):
            res.record_step(
                h2core.Step(
                    label="hub",
                    command=[f"{REPO}/target/debug/p2pc-server", "serve"],
                    exit_code=1,
                    stderr=f"bound {OTHER_V4}:4000 and 127.0.0.1:5000 in {home}/x",
                )
            )
            raise h2core.CheckFailed("x")
        h2core.REDACTOR.add_alias(str(REPO), "<repo>")
        out = h2report.write_into(self.dir, _report([res.finish()]))
        text = (out / "report.json").read_text() + (out / "report.md").read_text()
        self.assertIn("<repo>/target/debug/p2pc-server", text)
        self.assertNotIn(str(REPO), text)
        self.assertNotIn(OTHER_V4, text)
        self.assertIn("127.0.0.1:5000", text)
        if home != "/":
            self.assertNotIn(home + "/x", text)

    def test_each_run_gets_its_own_directory(self):
        a = h2report.new_run_dir(self.dir, "r")
        b = h2report.new_run_dir(self.dir, "r")
        self.assertNotEqual(a, b)
        self.assertTrue(a.is_dir() and b.is_dir())


# --------------------------------------------------------------------------------------------------------------
# The registry: one module per row of spec §16, plus E11 part 2b
# --------------------------------------------------------------------------------------------------------------


def _norm(text: str) -> str:
    return " ".join(text.replace("**", "").split())


class Registry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = SPEC_H2.read_text(encoding="utf-8")
        cls.rows = h2criteria.spec_rows(cls.spec)
        cls.mods = h2criteria.load_all()

    def test_the_spec_has_seventeen_criteria(self):
        self.assertEqual([r.id for r in self.rows], [f"AC-H2-{n}" for n in range(1, 18)])

    def test_there_is_one_module_per_spec_row_and_one_for_e11_part_2b(self):
        self.assertEqual([m.ID for m in self.mods], [r.id for r in self.rows] + ["E11-2b"])

    def test_each_module_quotes_its_row_of_the_spec(self):
        by_id = {r.id: r for r in self.rows}
        for m in self.mods:
            if m.ID == "E11-2b":
                e11 = _norm(next(line for line in self.spec.splitlines() if line.startswith("| **E11**")))
                self.assertIn(_norm(m.SPEC), e11)
                self.assertIn(_norm(m.HOW), e11)
                continue
            self.assertEqual(_norm(m.SPEC), _norm(by_id[m.ID].criterion), m.ID)
            self.assertEqual(_norm(m.HOW), _norm(by_id[m.ID].how), m.ID)

    def test_each_module_has_the_attributes_the_runner_uses(self):
        for m in self.mods:
            self.assertIsInstance(m.TITLE, str, m.ID)
            self.assertIsInstance(m.AUTOMATED, tuple, m.ID)
            self.assertTrue(all(isinstance(a, str) for a in m.AUTOMATED), m.ID)
            self.assertIsInstance(m.PROTOCOLS, tuple, m.ID)
            self.assertTrue(all(isinstance(p, h2manual.Protocol) for p in m.PROTOCOLS), m.ID)
            self.assertEqual(len({p.key for p in m.PROTOCOLS}), len(m.PROTOCOLS), m.ID)
            self.assertTrue(callable(m.run), m.ID)
            self.assertTrue(m.AUTOMATED or m.PROTOCOLS, f"{m.ID} checks nothing")

    def test_every_manual_part_of_the_spec_has_a_written_protocol(self):
        for m in self.mods:
            if "manual" in m.HOW.lower() or m.ID == "E11-2b":
                self.assertTrue(m.PROTOCOLS, f"{m.ID}: the spec says manual, but there is no protocol")

    def test_only_accepts_the_usual_spellings_and_refuses_unknown_ones(self):
        ids = [m.ID for m in self.mods]
        self.assertEqual(h2criteria.parse_only("AC-H2-7, ach2-11,ac-h2-07", ids), ["AC-H2-7", "AC-H2-11"])
        self.assertEqual(h2criteria.parse_only("e11-2b,AC-H2-1", ids), ["AC-H2-1", "E11-2b"])
        for bad in ("AC-H2-18", "AC-7", "", "AC-H2-7,,AC-H2-8", "x"):
            with self.assertRaises(ValueError, msg=bad):
                h2criteria.parse_only(bad, ids)

    def test_the_status_table_lists_every_criterion(self):
        table = h2criteria.status_table(self.mods)
        for m in self.mods:
            self.assertIn(f"| {m.ID} |", table)

    def test_the_readme_embeds_the_status_table_and_names_every_option(self):
        text = (HERE / "README.md").read_text(encoding="utf-8")
        self.assertIn(h2criteria.status_table(self.mods), text, "paste the output of run.py --list into README.md")
        options = [o for a in h2runner._parser()._actions for o in a.option_strings if o.startswith("--")]
        self.assertGreater(len(options), 10)
        for option in options:
            if option != "--help":
                self.assertIn(f"`{option}", text)
        for command in ("template", "set", "check", "steps", "checklist"):
            self.assertIn(f"record.py {command}", text)

    def test_every_test_a_criterion_names_is_in_the_sources(self):
        """A renamed or deleted test would make its criterion fail at run time: catch it here, in CI."""
        inv = h2si.inventory(REPO)
        known = {(t.file, t.name) for t in inv.rust}
        files = {t.file for t in inv.rust}
        named = 0
        for m in self.mods:
            for sel in getattr(m, "SELECTORS", ()):
                path, _, name = sel.partition("::")
                found = (path, name) in known if name else path in files
                self.assertTrue(found, f"{m.ID}: no test {sel} in the sources")
                named += 1
            for row in getattr(m, "ROWS", ()):
                self.assertTrue(inv.cited(row)[0] or inv.cited(row)[1], f"{m.ID}: no test cites {row}")
        self.assertGreater(named, 30)

    def test_every_module_runs_offline_and_passes_nothing_it_did_not_check(self):
        """No binaries, no cargo, no sheet, no options: what needs them skips, what needs a person is "manual: not
        run", and nothing fails (a failure here is a harness bug or a gap in this checkout's docs)."""
        with tempfile.TemporaryDirectory() as tmp:
            ctx = h2context.Context(h2context.Options(repo=REPO, bin_dir=Path(tmp), cargo=False))
            try:
                for m in self.mods:
                    res = m.run(ctx).finish()
                    self.assertIsInstance(res, h2core.Result, m.ID)
                    self.assertEqual(res.id, m.ID)
                    for chk in res.checks:
                        self.assertNotEqual(chk.status, h2core.FAIL, f"{m.ID}: {chk.name}: {chk.reason}")
                        if chk.status == h2core.PASS:
                            self.assertFalse(chk.name.endswith("(manual)"), f"{m.ID}: {chk.name}")
                    manual = [c for c in res.checks if c.name.endswith("(manual)")]
                    self.assertEqual(len(manual), len(m.PROTOCOLS), m.ID)
                    for chk in manual:
                        self.assertEqual((chk.status, chk.reason), (h2core.MANUAL, h2core.NOT_RUN), f"{m.ID}: {chk.name}")
                    self.assertNotEqual(res.status, h2core.PASS, f"{m.ID} cannot pass offline")
            finally:
                ctx.close()


# --------------------------------------------------------------------------------------------------------------
# The runner
# --------------------------------------------------------------------------------------------------------------


def _mod(ident: str, run, protocols=()):
    return types.SimpleNamespace(
        ID=ident, TITLE=f"t{ident}", SPEC="s", HOW="h", AUTOMATED=("a",), PROTOCOLS=tuple(protocols), NEEDS=(), run=run
    )


def _passing_as(ident: str):
    def run(ctx):
        res = ctx.begin(ident, f"t{ident}")
        res.add_check("c", h2core.PASS)
        return res

    return run


_passing = _passing_as("AC-H2-1")


class Runner(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _main(self, argv, mods):
        import contextlib
        import io

        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = h2runner.main(["--report-dir", str(self.dir / "reports"), *argv], loader=lambda: mods)
        return code, out.getvalue(), err.getvalue()

    def _report(self) -> dict:
        (run_dir,) = list((self.dir / "reports").iterdir())
        return json.loads((run_dir / "report.json").read_text())

    def test_list_prints_the_table_and_runs_nothing(self):
        def boom(ctx):
            raise AssertionError("must not run")

        code, out, _ = self._main(["--list"], [_mod("AC-H2-1", boom)])
        self.assertEqual(code, 0)
        self.assertIn("| AC-H2-1 |", out)
        self.assertFalse((self.dir / "reports").exists())

    def test_a_manual_criterion_not_run_is_reported_and_fails_only_the_strict_gate(self):
        def manual(ctx):
            res = ctx.begin("AC-H2-1", "t")
            h2manual.add_checks(res, _fake_module(), ctx.sheet)
            return res

        mods = [_mod("AC-H2-1", manual, (_protocol(),))]
        code, _, err = self._main([], mods)
        self.assertEqual(code, 0)
        self.assertIn("MANUAL", err)
        self.assertEqual(self._report()["criteria"][0]["status"], "manual")
        code, _, _ = self._main(["--strict"], mods)
        self.assertEqual(code, 1)

    def test_a_failing_criterion_makes_the_run_fail(self):
        def failing(ctx):
            res = ctx.begin("AC-H2-2", "t")
            res.add_check("c", h2core.FAIL, "wrong")
            return res

        code, _, _ = self._main([], [_mod("AC-H2-1", _passing), _mod("AC-H2-2", failing)])
        self.assertEqual(code, 1)

    def test_a_script_bug_is_a_failure_of_that_criterion_only(self):
        def crash(ctx):
            ctx.begin("AC-H2-1", "t")
            raise ZeroDivisionError("x")

        def not_a_result(ctx):
            return "nope"

        mods = [_mod("AC-H2-1", crash), _mod("AC-H2-2", not_a_result), _mod("AC-H2-3", _passing_as("AC-H2-3"))]
        code, _, _ = self._main([], mods)
        self.assertEqual(code, 1)
        crit = {c["id"]: c for c in self._report()["criteria"]}
        self.assertEqual(crit["AC-H2-1"]["status"], "fail")
        self.assertIn("ZeroDivisionError", crit["AC-H2-1"]["reason"])
        self.assertIn("harness bug", crit["AC-H2-2"]["reason"])
        self.assertEqual(crit["AC-H2-3"]["status"], "pass")

    def test_ctrl_c_stops_the_run_and_keeps_what_was_recorded(self):
        def interrupted(ctx):
            res = ctx.begin("AC-H2-2", "t")
            res.add_check("before", h2core.PASS)
            raise KeyboardInterrupt

        code, _, _ = self._main([], [_mod("AC-H2-1", _passing), _mod("AC-H2-2", interrupted), _mod("AC-H2-3", _passing)])
        self.assertEqual(code, 130)
        rep = self._report()
        self.assertTrue(rep["run"]["interrupted"])
        self.assertEqual([c["id"] for c in rep["criteria"]], ["AC-H2-1", "AC-H2-2"])

    def test_only_runs_the_named_criteria_and_an_unknown_one_is_a_usage_error(self):
        seen = []

        def record(ident):
            def run(ctx):
                seen.append(ident)
                res = ctx.begin(ident, "t")
                res.add_check("c", h2core.PASS)
                return res

            return run

        mods = [_mod("AC-H2-1", record("AC-H2-1")), _mod("AC-H2-2", record("AC-H2-2"))]
        code, _, _ = self._main(["--only", "ac-h2-2"], mods)
        self.assertEqual((code, seen), (0, ["AC-H2-2"]))
        code, _, err = self._main(["--only", "AC-H2-9"], mods)
        self.assertEqual(code, 2)
        self.assertIn("unknown criterion", err)

    def test_an_invalid_sheet_is_a_usage_error_that_never_echoes_a_secret(self):
        sheet = self.dir / "sheet.json"
        data = h2manual.template([_fake_module()])
        data["criteria"]["AC-H2-1"]["clean-vm"]["notes"] = f"oops {FAKE_KEY}"
        sheet.write_text(json.dumps(data), encoding="utf-8")
        code, out, err = self._main(["--sheet", str(sheet)], [_mod("AC-H2-1", _passing, (_protocol(),))])
        self.assertEqual(code, 2)
        self.assertIn("secret", err)
        self.assertNotIn(FAKE_KEY, out + err)

    def test_the_report_names_the_sheet_by_file_name_and_hash_only(self):
        sheet = self.dir / "results.json"
        sheet.write_text(json.dumps(h2manual.template([_fake_module()])), encoding="utf-8")
        code, _, _ = self._main(["--sheet", str(sheet)], [_mod("AC-H2-1", _passing, (_protocol(),))])
        self.assertEqual(code, 0)
        rep = self._report()
        self.assertEqual(rep["run"]["options"]["sheet"]["name"], "results.json")
        self.assertNotIn(str(self.dir), json.dumps(rep))

    def test_kvm_agent_is_split_into_a_command_and_an_empty_one_is_a_usage_error(self):
        seen = {}

        def run(ctx):
            seen["kvm_agent"] = ctx.options.kvm_agent
            return _passing(ctx)

        for bad in ("", "   ", "p2pc-agent 'unclosed"):
            code, _, err = self._main(["--kvm-agent", bad], [_mod("AC-H2-1", _passing)])
            self.assertEqual(code, 2, bad)
            self.assertIn("--kvm-agent", err)
        self.assertFalse(seen, "a usage error runs nothing")
        code, _, _ = self._main(["--kvm-agent", "sudo -n runuser -u p2pc -- '/opt/p2pc bin/p2pc-agent'"], [_mod("AC-H2-1", run)])
        self.assertEqual(code, 0)
        self.assertEqual(seen["kvm_agent"], ["sudo", "-n", "runuser", "-u", "p2pc", "--", "/opt/p2pc bin/p2pc-agent"])
        # The report says that the option was given, not the command (it may hold a path of the machine).
        self.assertIs(self._report()["run"]["options"]["kvm_agent"], True)

    def test_without_kvm_agent_a_criterion_sees_none(self):
        seen = {}

        def run(ctx):
            seen["kvm_agent"] = ctx.options.kvm_agent
            return _passing(ctx)

        code, _, _ = self._main([], [_mod("AC-H2-1", run)])
        self.assertEqual((code, seen["kvm_agent"]), (0, None))
        self.assertIs(self._report()["run"]["options"]["kvm_agent"], False)

    def test_live_node_needs_its_shell_and_an_id_and_the_report_holds_neither(self):
        seen = {}

        def run(ctx):
            seen.update(node=ctx.options.live_node, shell=ctx.options.live_node_shell)
            return _passing(ctx)

        node = "node_01J00000000000000000000000"
        for bad in (
            ["--live-node", node],
            ["--live-node-shell", "ssh lab-node"],
            ["--live-node", "spare-pc", "--live-node-shell", "ssh lab-node"],
            ["--live-node", node, "--live-node-shell", "  "],
            ["--live-node", node, "--live-node-shell", "ssh 'unclosed"],
        ):
            code, _, err = self._main(bad, [_mod("AC-H2-1", _passing)])
            self.assertEqual(code, 2, bad)
            self.assertIn("--live-node", err)
        self.assertFalse(seen, "a usage error runs nothing")
        code, _, _ = self._main(
            ["--live-node", node, "--live-node-shell", "ssh -o BatchMode=yes 'lab node'"], [_mod("AC-H2-1", run)]
        )
        self.assertEqual(code, 0)
        self.assertEqual(seen, {"node": node, "shell": ["ssh", "-o", "BatchMode=yes", "lab node"]})
        # The report says that the options were given, not the node or the command (a host name of the lab).
        options = self._report()["run"]["options"]
        self.assertIs(options["live_node"], True)
        self.assertNotIn(node, json.dumps(options))
        self.assertNotIn("lab node", json.dumps(options))

    def test_without_live_node_a_criterion_sees_none(self):
        seen = {}

        def run(ctx):
            seen.update(node=ctx.options.live_node, shell=ctx.options.live_node_shell)
            return _passing(ctx)

        code, _, _ = self._main([], [_mod("AC-H2-1", run)])
        self.assertEqual((code, seen), (0, {"node": None, "shell": None}))
        self.assertIs(self._report()["run"]["options"]["live_node"], False)

    def test_a_relay_must_be_an_https_url_or_n0(self):
        for bad in ("http://localhost:3340/", "https://relay.example.invalid/path", "relay.example.invalid"):
            code, _, err = self._main(["--relay", bad], [_mod("AC-H2-1", _passing)])
            self.assertEqual(code, 2, bad)
            self.assertIn("--relay", err)
        code, _, _ = self._main(["--relay", "n0", "--relay", "https://relay.example.invalid/"], [_mod("AC-H2-1", _passing)])
        self.assertEqual(code, 0)

    def test_the_v01_clients_reach_the_criteria_and_the_report_keeps_no_path_of_them(self):
        seen = {}

        def capture(ctx):
            seen.update(cli=ctx.options.h1_cli, sdk=ctx.options.h1_sdk, machines=ctx.options.h1_machines)
            return _passing_as("AC-H2-12")(ctx)

        cli, sdk, machines = self.dir / "v01" / "p2pc", self.dir / "v01" / "sdk", self.dir / "lab" / "machines.toml"
        argv = ["--h1-cli", str(cli), "--h1-sdk", str(sdk), "--h1-machines", str(machines)]
        code, _, _ = self._main(argv, [_mod("AC-H2-12", capture)])
        self.assertEqual(code, 0)
        self.assertEqual(seen, {"cli": cli, "sdk": sdk, "machines": machines})
        options = self._report()["run"]["options"]
        self.assertEqual((options["h1_cli"], options["h1_sdk"], options["h1_machines"]), (True, True, "machines.toml"))
        self.assertNotIn(str(self.dir), json.dumps(self._report()))


# --------------------------------------------------------------------------------------------------------------
# The local hub and the test devices
# --------------------------------------------------------------------------------------------------------------

# A stand-in for p2pc-device-test-client: it reads the ticket from stdin, says what it got (never the ticket itself),
# then reports requests until its stdin closes, like the real client (crates/p2pc-device/src/bin/test_client.rs).
FAKE_CLIENT = r'''#!/usr/bin/env python3
import json, sys
ticket = sys.stdin.readline().strip()
def emit(**ev):
    print(json.dumps(ev), flush=True)
emit(event="paired", node_id="n" * 64, device_id="dev_FAKE", hub="h" * 64, hub_name="",
     argv_has_ticket=any(ticket in a for a in sys.argv), ticket_len=len(ticket))
emit(event="connected")
for _ in range(3):
    emit(event="request", status=200)
print("not json", flush=True)
sys.stdin.read()  # until the harness closes stdin
emit(event="stopped", streams=0)
sys.exit(0)
'''


class LocalHubConfig(unittest.TestCase):
    def test_the_hub_config_keeps_to_loopback_and_an_unreachable_relay_by_default(self):
        text = h2local.hub_config(port=7000, data_dir=Path("/tmp/h2 hub"), relays=None, direct_addresses=None)
        self.assertIn('bind = "127.0.0.1:7000"', text)
        self.assertIn('data_dir = "/tmp/h2 hub"', text)
        self.assertIn('relays = ["https://relay.example.invalid/"]', text)
        self.assertIn('direct_addresses = ["127.0.0.0/8"]', text)
        self.assertIn('web_app_origin = "https://web.example.invalid"', text)

    def test_n0_means_an_empty_relay_list_and_none_means_no_direct_address(self):
        text = h2local.hub_config(port=7000, data_dir=Path("/x"), relays=[], direct_addresses="none")
        self.assertIn("relays = []", text)
        self.assertIn('direct_addresses = "none"', text)

    def test_a_quote_in_a_path_cannot_break_the_toml(self):
        text = h2local.hub_config(port=1, data_dir=Path('/tmp/a"b'), relays=None, direct_addresses=None)
        self.assertIn(r'data_dir = "/tmp/a\"b"', text)

    def test_the_admin_key_is_read_from_init_and_registered_as_a_secret(self):
        out = f"Initialised x\nADMIN API KEY (shown once): {FAKE_KEY}\nStore it now.\n"
        self.assertEqual(h2local.parse_admin_key(out), FAKE_KEY)
        self.assertIsNone(h2local.parse_admin_key("nothing here"))

    def test_the_gateway_sockets_are_read_from_its_log_line(self):
        line = (
            "2026-12-05T14:38:58Z  INFO p2pc_server::gateway: node gateway listening node_id=e299 "
            "sockets=[127.0.0.1:37091, [::1]:4000]"
        )
        self.assertEqual(h2local.parse_gateway_sockets(line), ["127.0.0.1:37091", "[::1]:4000"])
        self.assertEqual(h2local.parse_gateway_sockets("... node gateway listening sockets=[]"), [])
        self.assertIsNone(h2local.parse_gateway_sockets("p2pc-server listening bind=127.0.0.1:1"))


class FakeTestDevice(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.bin = Path(self.tmp.name)
        exe = self.bin / "p2pc-device-test-client"
        exe.write_text(FAKE_CLIENT, encoding="utf-8")
        exe.chmod(0o755)

    def tearDown(self):
        self.tmp.cleanup()

    def test_the_ticket_goes_through_stdin_and_events_are_read_as_they_come(self):
        dev = h2local.TestDevice(self.bin / "p2pc-device-test-client", FAKE_PAIR, label="acc-a", hub_addrs=["127.0.0.1:1"])
        dev.start()
        try:
            paired = dev.wait_for(lambda ev: ev.get("event") == "paired", timeout=20)
            self.assertIsNotNone(paired)
            self.assertFalse(paired["argv_has_ticket"])
            self.assertEqual(paired["ticket_len"], len(FAKE_PAIR))
            self.assertTrue(dev.wait_until(lambda: dev.count("request", status=200) >= 3, timeout=20))
            self.assertIn("not json", dev.raw_lines())
        finally:
            code = dev.stop(timeout=20)
        self.assertEqual(code, 0)
        self.assertEqual(dev.events("stopped")[0]["streams"], 0)
        self.assertNotIn(FAKE_PAIR, " ".join(dev.argv))

    def test_a_missing_event_times_out_with_none(self):
        dev = h2local.TestDevice(self.bin / "p2pc-device-test-client", FAKE_PAIR, label="acc-b", hub_addrs=[])
        dev.start()
        try:
            self.assertIsNone(dev.wait_for(lambda ev: ev.get("event") == "refused", timeout=0.3))
        finally:
            dev.stop(timeout=20)


# --------------------------------------------------------------------------------------------------------------
# The security invariants: which tests cite them, what cargo and vitest say about those tests
# --------------------------------------------------------------------------------------------------------------

RUST_FIXTURE = '''\
//! The module.

/// Not a test, although it cites SI-H2-9.
fn helper() {}

#[cfg(test)]
mod tests {
    use super::*;

    /// SI-H2-4: revoking closes the streams.
    #[tokio::test(flavor = "multi_thread")]
    async fn revoke_closes_streams() {
        helper();
    }

    #[test]
    fn si13_lease_timer_fires() {
        assert!(true, "the agent stops first (SI-13)");
    }

    // SI-H2-10: the golden argv. Needs Podman.
    #[test]
    #[ignore = "needs podman"]
    fn golden_argv_on_a_real_podman() {}

    #[test]
    fn unrelated() {
        let s = "SI-H2-1x is not a citation, SI-H2-22 is";
        let _ = s;
    }

    #[cfg(windows)]
    mod windows_only {
        /// SI-H2-11 on Windows.
        #[test]
        fn no_tcp_listener() {}
    }
}
'''


class SourceScan(unittest.TestCase):
    def test_tests_and_their_citations_are_found(self):
        found = {t.name: t for t in h2si.scan_rust(RUST_FIXTURE, "crates/a/src/conn.rs")}
        self.assertEqual(
            set(found), {"revoke_closes_streams", "si13_lease_timer_fires", "golden_argv_on_a_real_podman", "unrelated", "no_tcp_listener"}
        )
        self.assertEqual(found["revoke_closes_streams"].cites, frozenset({"SI-H2-4"}))
        self.assertEqual(found["si13_lease_timer_fires"].cites, frozenset({"SI-13"}))
        self.assertEqual(found["golden_argv_on_a_real_podman"].cites, frozenset({"SI-H2-10"}))
        self.assertEqual(found["unrelated"].cites, frozenset({"SI-H2-22"}))
        self.assertEqual(found["no_tcp_listener"].cites, frozenset({"SI-H2-11"}))

    def test_ignore_cfg_and_module_path_are_recorded(self):
        found = {t.name: t for t in h2si.scan_rust(RUST_FIXTURE, "crates/a/src/conn.rs")}
        self.assertTrue(found["golden_argv_on_a_real_podman"].ignored)
        self.assertFalse(found["revoke_closes_streams"].ignored)
        self.assertEqual(found["no_tcp_listener"].cfg, "windows")
        self.assertIsNone(found["revoke_closes_streams"].cfg)
        self.assertEqual(found["no_tcp_listener"].inline_modules, ("tests", "windows_only"))
        self.assertEqual(found["revoke_closes_streams"].line, 12)

    def test_module_paths_follow_the_file_layout(self):
        self.assertEqual(h2si.file_module("src/lib.rs"), ())
        self.assertEqual(h2si.file_module("src/main.rs"), ())
        self.assertEqual(h2si.file_module("src/connection/watchdog.rs"), ("connection", "watchdog"))
        self.assertEqual(h2si.file_module("src/executor/mod.rs"), ("executor",))
        self.assertEqual(h2si.file_module("tests/connection.rs"), ())
        self.assertEqual(h2si.file_module("src/bin/test_client.rs"), ())

    def test_web_titles_cite_rows(self):
        text = (
            'describe("hostile text (SI-H2-12)", () => {\n'
            '  it("renders <script> inert", () => {});\n'
            "});\n"
            "// SI-H2-16 in a comment is not a title\n"
            "test.each([1])('vectors of SI-H2-16 %s', () => {});\n"
        )
        self.assertEqual(h2si.scan_web_titles(text), {"SI-H2-12", "SI-H2-16"})

    def test_spec_rows_are_read_from_the_tables(self):
        spec = "| SI-H2-1 | a |\n| SI-H2-2 | b |\n| SI-H2-10 | c |\nSI-H2-99 in text\n"
        self.assertEqual(h2si.spec_rows(spec, "SI-H2-"), ["SI-H2-1", "SI-H2-2", "SI-H2-10"])
        self.assertEqual(h2si.spec_rows("| SI-1 | a |\n| SI-13 | b |\n| SI-H2-1 | c |\n", "SI-"), ["SI-1", "SI-13"])

    def test_the_inventory_walks_the_rust_sources_and_the_web_tests(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "crates" / "a" / "src").mkdir(parents=True)
            (root / "crates" / "a" / "Cargo.toml").write_text('[package]\nname = "a"\n')
            (root / "crates" / "a" / "src" / "conn.rs").write_text(RUST_FIXTURE)
            (root / "target" / "debug").mkdir(parents=True)
            (root / "target" / "debug" / "junk.rs").write_text(RUST_FIXTURE)
            (root / "apps" / "web" / "src").mkdir(parents=True)
            (root / "apps" / "web" / "src" / "x.test.ts").write_text('describe("y (SI-H2-12)", () => {});\n')
            (root / "apps" / "web" / "node_modules" / "z").mkdir(parents=True)
            (root / "apps" / "web" / "node_modules" / "z" / "q.test.ts").write_text('it("SI-H2-3", () => {});\n')
            inv = h2si.inventory(root)
        self.assertEqual({t.file for t in inv.rust}, {"crates/a/src/conn.rs"})
        self.assertEqual({t.package for t in inv.rust}, {"crates/a"})
        self.assertEqual(inv.web, {"apps/web/src/x.test.ts": {"SI-H2-12"}})
        self.assertEqual(inv.cited("SI-H2-12"), ([], ["apps/web/src/x.test.ts"]))


CARGO_OUT = """\
{"reason":"compiler-artifact","package_id":"path+file:///R/crates/a#0.2.0","manifest_path":"/R/crates/a/Cargo.toml","target":{"kind":["lib"],"crate_types":["lib"],"name":"a","src_path":"/R/crates/a/src/lib.rs","test":true},"profile":{"test":true},"features":[],"filenames":["/R/target/debug/deps/a-1111"],"executable":"/R/target/debug/deps/a-1111","fresh":true}
{"reason":"compiler-artifact","package_id":"path+file:///R/crates/a#0.2.0","manifest_path":"/R/crates/a/Cargo.toml","target":{"kind":["lib"],"crate_types":["lib"],"name":"a","src_path":"/R/crates/a/src/lib.rs","test":true},"profile":{"test":false},"features":[],"filenames":["/R/target/debug/deps/liba-3333.rlib"],"executable":null,"fresh":true}
{"reason":"compiler-artifact","package_id":"path+file:///R/crates/a#0.2.0","manifest_path":"/R/crates/a/Cargo.toml","target":{"kind":["test"],"crate_types":["bin"],"name":"conn","src_path":"/R/crates/a/tests/conn.rs","test":true},"profile":{"test":true},"features":[],"filenames":["/R/target/debug/deps/conn-2222"],"executable":"/R/target/debug/deps/conn-2222","fresh":false}
{"reason":"compiler-message","package_id":"path+file:///R/crates/b#0.2.0","manifest_path":"/R/crates/b/Cargo.toml","target":{"kind":["lib"],"name":"b","src_path":"/R/crates/b/src/lib.rs"},"message":{"level":"error","rendered":"error[E0425]: cannot find value `x` in this scope\\n --> crates/b/src/lib.rs:3:5\\n"}}
{"reason":"build-finished","success":false}
error: could not compile `b` (lib test) due to 1 previous error
    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.31s
     Running unittests src/lib.rs (target/debug/deps/a-1111)

running 4 tests
test conn::tests::revoke_closes_streams ... ok
test conn::tests::si13_lease_timer_fires ... FAILED
test conn::tests::golden_argv_on_a_real_podman ... ignored, needs podman
test other::revoke_closes_streams ... ok

failures:

---- conn::tests::si13_lease_timer_fires stdout ----
test conn::tests::fake ... ok

failures:
    conn::tests::si13_lease_timer_fires

test result: FAILED. 2 passed; 1 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s

error: test failed, to rerun pass `-p a --lib`
     Running tests/conn.rs (target/debug/deps/conn-2222)

running 1 test
test reconnects ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests a

running 1 test
test crates/a/src/lib.rs - (line 5) ... ok
"""


class CargoOutput(unittest.TestCase):
    def setUp(self):
        self.run = h2si.parse_cargo(CARGO_OUT, cwd=Path("/R"), repo=Path("/R"))

    def test_test_binaries_are_mapped_to_their_package_and_source(self):
        b = self.run.binaries["target/debug/deps/a-1111"]
        self.assertEqual((b.package, b.src_path), ("crates/a", "crates/a/src/lib.rs"))
        self.assertEqual(self.run.binaries["target/debug/deps/conn-2222"].src_path, "crates/a/tests/conn.rs")
        self.assertEqual(len(self.run.binaries), 2)

    def test_results_failures_and_compile_errors_are_read(self):
        got = {(r.binary, r.name): r.status for r in self.run.results}
        self.assertEqual(
            got,
            {
                ("target/debug/deps/a-1111", "conn::tests::revoke_closes_streams"): "ok",
                ("target/debug/deps/a-1111", "conn::tests::si13_lease_timer_fires"): "failed",
                ("target/debug/deps/a-1111", "conn::tests::golden_argv_on_a_real_podman"): "ignored",
                ("target/debug/deps/a-1111", "other::revoke_closes_streams"): "ok",
                ("target/debug/deps/conn-2222", "reconnects"): "ok",
            },
        )
        self.assertEqual(self.run.results[0].target, "unittests src/lib.rs")
        self.assertTrue(any("could not compile `b`" in e for e in self.run.errors), self.run.errors)
        self.assertTrue(any("E0425" in e for e in self.run.errors), self.run.errors)

    def test_a_cited_test_is_found_by_package_file_and_module(self):
        tests = {t.name: t for t in h2si.scan_rust(RUST_FIXTURE, "crates/a/src/conn.rs", package="crates/a")}
        found = h2si.find_results(tests["revoke_closes_streams"], self.run)
        self.assertEqual([r.name for r in found], ["conn::tests::revoke_closes_streams"])
        self.assertEqual([r.status for r in h2si.find_results(tests["si13_lease_timer_fires"], self.run)], ["failed"])
        self.assertEqual(h2si.find_results(tests["no_tcp_listener"], self.run), [])

    @staticmethod
    def _run_of(*results: tuple[str, str]) -> "h2si.CargoRun":
        """A run of crates/a: its library's unit tests (a-1111) and two integration tests (conn-2222, other-4444)."""
        return h2si.CargoRun(
            binaries={
                "a-1111": h2si.Binary("crates/a", "crates/a/src/lib.rs", "lib"),
                "conn-2222": h2si.Binary("crates/a", "crates/a/tests/conn.rs", "test"),
                "other-4444": h2si.Binary("crates/a", "crates/a/tests/other.rs", "test"),
            },
            results=[h2si.TestResult(binary, "", name, "ok") for binary, name in results],
        )

    def test_a_test_of_the_same_name_in_another_module_never_stands_in_for_a_missing_one(self):
        # conn::tests::revoke_closes_streams is not in the run (left out by a #[cfg], say): its namesakes are no result
        # of it, whether one or several.
        cited = _rt("revoke_closes_streams", {"SI-H2-4"}, inline_modules=("tests",))
        one = self._run_of(("a-1111", "other::revoke_closes_streams"))
        self.assertEqual(h2si.find_results(cited, one), [])
        two = self._run_of(("a-1111", "other::revoke_closes_streams"), ("a-1111", "third::tests::revoke_closes_streams"))
        self.assertEqual(h2si.find_results(cited, two), [])
        both = self._run_of(("a-1111", "other::revoke_closes_streams"), ("a-1111", "conn::tests::revoke_closes_streams"))
        self.assertEqual([r.name for r in h2si.find_results(cited, both)], ["conn::tests::revoke_closes_streams"])

    def test_an_integration_test_is_found_only_in_the_binary_of_its_own_file(self):
        cited = _rt("reconnects", {"SI-H2-4"}, file="crates/a/tests/conn.rs", inline_modules=())
        self.assertEqual(h2si.find_results(cited, self._run_of(("other-4444", "reconnects"))), [])
        found = h2si.find_results(cited, self._run_of(("other-4444", "reconnects"), ("conn-2222", "reconnects")))
        self.assertEqual([r.binary for r in found], ["conn-2222"])

    def test_a_file_mounted_with_a_path_attribute_takes_the_module_path_of_its_mount(self):
        # src/sandbox/driver.rs mounts driver_tests.rs as its `tests` module, which mounts more_tests.rs as `more`:
        # their tests run as sandbox::driver::tests::… and sandbox::driver::tests::more::…, not as the file layout says.
        files = {
            "src/sandbox/mod.rs": "pub mod driver;\n",
            "src/sandbox/driver.rs": 'pub fn run() {}\n\n#[cfg(test)]\n#[path = "driver_tests.rs"]\nmod tests;\n',
            "src/sandbox/driver_tests.rs": (
                '/// SI-H2-10\n#[test]\nfn golden_argv() {}\n\n#[path = "more_tests.rs"]\nmod more;\n'
            ),
            "src/sandbox/more_tests.rs": "/// SI-H2-10\n#[test]\nfn no_network() {}\n",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "crates" / "a").mkdir(parents=True)
            (root / "crates" / "a" / "Cargo.toml").write_text('[package]\nname = "a"\n')
            for rel, text in files.items():
                (root / "crates" / "a" / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / "crates" / "a" / rel).write_text(text)
            tests = {t.name: t for t in h2si.inventory(root).rust}
        run = self._run_of(
            ("a-1111", "sandbox::driver::tests::golden_argv"), ("a-1111", "sandbox::driver::tests::more::no_network")
        )
        self.assertEqual(
            [r.name for r in h2si.find_results(tests["golden_argv"], run)], ["sandbox::driver::tests::golden_argv"]
        )
        self.assertEqual(
            [r.name for r in h2si.find_results(tests["no_network"], run)], ["sandbox::driver::tests::more::no_network"]
        )


def _rt(name: str, cites: set[str], **over) -> "h2si.RustTest":
    """A test of RUST_FIXTURE's conn.rs, in its `mod tests` unless ``over`` says otherwise."""
    fields = dict(
        file="crates/a/src/conn.rs", package="crates/a", name=name, line=1, cites=frozenset(cites), inline_modules=("tests",)
    )
    fields.update(over)
    return h2si.RustTest(**fields)


class RowVerdicts(unittest.TestCase):
    def setUp(self):
        self.run = h2si.parse_cargo(CARGO_OUT, cwd=Path("/R"), repo=Path("/R"))
        self.suites = h2si.Suites(root=self.run, desktop=None, web=None, web_skip="apps/web/node_modules is missing")

    def _judge(self, row, tests, web_files=(), **over):
        inv = h2si.Inventory(rust=list(tests), web={f: {row} for f in web_files})
        return h2si.judge_row(row, inv, self.suites, **over)

    def test_a_row_with_no_test_fails(self):
        v = self._judge("SI-H2-7", [])
        self.assertEqual(v.status, h2core.FAIL)
        self.assertIn("no test cites SI-H2-7", v.reason)

    def test_a_row_whose_tests_pass_passes(self):
        v = self._judge("SI-H2-4", [_rt("revoke_closes_streams", {"SI-H2-4"})])
        self.assertEqual((v.status, v.evidence["passed"]), (h2core.PASS, 1))

    def test_one_failing_test_fails_the_row_and_is_named(self):
        tests = [_rt("revoke_closes_streams", {"SI-H2-4"}), _rt("si13_lease_timer_fires", {"SI-H2-4"})]
        v = self._judge("SI-H2-4", tests)
        self.assertEqual(v.status, h2core.FAIL)
        self.assertIn("si13_lease_timer_fires", v.reason)

    def test_an_ignored_test_is_a_skip_that_names_the_option(self):
        tests = [_rt("revoke_closes_streams", {"SI-H2-10"}), _rt("golden_argv_on_a_real_podman", {"SI-H2-10"}, ignored=True)]
        v = self._judge("SI-H2-10", tests)
        self.assertEqual(v.status, h2core.SKIP)
        self.assertIn("--include-ignored", v.reason)

    def test_a_test_missing_from_the_run_fails_unless_a_cfg_leaves_it_out(self):
        v = self._judge("SI-H2-11", [_rt("never_ran", {"SI-H2-11"})])
        self.assertEqual(v.status, h2core.FAIL)
        self.assertIn("not in the output", v.reason)
        v = self._judge("SI-H2-11", [_rt("never_ran", {"SI-H2-11"}, cfg="windows")])
        self.assertEqual(v.status, h2core.SKIP)
        self.assertIn("windows", v.reason)

    def test_web_tests_that_could_not_run_are_a_skip_with_the_install_command(self):
        v = self._judge("SI-H2-12", [], web_files=["apps/web/src/x.test.ts"])
        self.assertEqual(v.status, h2core.SKIP)
        self.assertIn("node_modules", v.reason)

    def test_web_results_are_matched_by_their_titles(self):
        data = {
            "testResults": [
                {
                    "name": "/R/apps/web/src/x.test.ts",
                    "assertionResults": [
                        {"ancestorTitles": ["hostile text (SI-H2-12)"], "title": "inert", "status": "passed"},
                        {"ancestorTitles": ["other"], "title": "x", "status": "failed"},
                    ],
                }
            ]
        }
        web = h2si.parse_vitest(data, repo=Path("/R"))
        self.assertEqual(web[0].file, "apps/web/src/x.test.ts")
        suites = h2si.Suites(root=self.run, desktop=None, web=web, web_lint_ok=True)
        inv = h2si.Inventory(rust=[], web={"apps/web/src/x.test.ts": {"SI-H2-12"}})
        v = h2si.judge_row("SI-H2-12", inv, suites)
        # The titled test and the sink lint; the failing test titled "x" is not SI-H2-12's.
        self.assertEqual((v.status, v.evidence["passed"]), (h2core.PASS, 2))
        self.assertIn("apps/web: npm run lint (the sink lint)", v.evidence["tests"])
        data["testResults"][0]["assertionResults"][0]["status"] = "failed"
        v = h2si.judge_row("SI-H2-12", inv, h2si.Suites(root=self.run, desktop=None, web=h2si.parse_vitest(data, Path("/R")), web_lint_ok=True))
        self.assertEqual(v.status, h2core.FAIL)

    def test_the_sink_lint_is_part_of_si_h2_12(self):
        inv = h2si.Inventory(rust=[], web={"apps/web/src/x.test.ts": {"SI-H2-12"}})
        web = [h2si.WebResult("apps/web/src/x.test.ts", ("t (SI-H2-12)", "inert"), "passed")]
        v = h2si.judge_row("SI-H2-12", inv, h2si.Suites(root=self.run, desktop=None, web=web, web_lint_ok=False))
        self.assertEqual(v.status, h2core.FAIL)
        self.assertIn("lint", v.reason)

    def test_the_cargo_run_not_done_is_a_skip(self):
        suites = h2si.Suites(root=None, desktop=None, web=None, root_skip="--no-cargo", web_skip="--no-cargo")
        inv = h2si.Inventory(rust=[_rt("revoke_closes_streams", {"SI-H2-4"})], web={})
        v = h2si.judge_row("SI-H2-4", inv, suites)
        self.assertEqual(v.status, h2core.SKIP)
        self.assertIn("--no-cargo", v.reason)


class SelectedTests(unittest.TestCase):
    def setUp(self):
        run = h2si.parse_cargo(CARGO_OUT, cwd=Path("/R"), repo=Path("/R"))
        self.suites = h2si.Suites(root=run, desktop=None, web=None)
        tests = h2si.scan_rust(RUST_FIXTURE, "crates/a/src/conn.rs", package="crates/a")
        self.inv = h2si.Inventory(rust=tests, web={})

    def test_a_named_test_and_a_whole_file_are_selected(self):
        v = h2si.judge_selected(self.inv, self.suites, ["crates/a/src/conn.rs::revoke_closes_streams"])
        self.assertEqual((v.status, v.evidence["passed"]), (h2core.PASS, 1))
        v = h2si.judge_selected(self.inv, self.suites, ["crates/a/src/conn.rs"])
        self.assertEqual(v.status, h2core.FAIL)  # the file holds the failing si13_ test
        self.assertIn("si13_lease_timer_fires", v.reason)

    def test_a_selector_that_names_nothing_fails(self):
        for sel in ("crates/a/src/conn.rs::renamed_test", "crates/a/src/gone.rs"):
            v = h2si.judge_selected(self.inv, self.suites, [sel])
            self.assertEqual(v.status, h2core.FAIL, sel)
            self.assertIn("no test", v.reason)


class _FakeSuiteCtx:
    """What run_suites uses of a Context: options, state, repo and exec (which records instead of running)."""

    def __init__(self, step_over=None, **opts):
        self.repo = Path("/R")
        self.state = {}
        self.options = types.SimpleNamespace(**{"cargo": True, "include_ignored": False, **opts})
        self.calls = []
        self._over = step_over or {}

    def exec(self, argv, *, label, timeout, env=None, input=None, cwd=None, merge_stderr=False):
        self.calls.append(types.SimpleNamespace(argv=argv, env=env or {}, merge_stderr=merge_stderr, label=label, cwd=cwd))
        fields = {"exit_code": 0, "stdout": CARGO_OUT, **self._over}
        return h2core.Step(label=label, command=argv, **fields)


class RunSuites(unittest.TestCase):
    def test_both_workspaces_run_once_and_the_web_tests_skip_without_node_modules(self):
        ctx = _FakeSuiteCtx()
        suites = h2si.run_suites(ctx)
        root, desktop = ctx.calls
        for flag in ("--locked", "--workspace", "--all-features", "--no-fail-fast", "--message-format=json"):
            self.assertIn(flag, root.argv)
        self.assertNotIn("--include-ignored", root.argv)
        self.assertTrue(root.merge_stderr and desktop.merge_stderr)
        self.assertEqual(Path(desktop.argv[desktop.argv.index("--manifest-path") + 1]), Path("/R/apps/desktop/src-tauri/Cargo.toml"))
        self.assertEqual(desktop.env["CARGO_TARGET_DIR"], str(Path("/R/target/desktop")))
        self.assertTrue(suites.root.results)
        self.assertIsNone(suites.web)
        self.assertIn("npm --prefix apps/web ci", suites.web_skip)
        self.assertIs(h2si.run_suites(ctx), suites)
        self.assertEqual(len(ctx.calls), 2)

    def test_include_ignored_reaches_the_test_binaries(self):
        ctx = _FakeSuiteCtx(include_ignored=True)
        h2si.run_suites(ctx)
        for call in ctx.calls:
            self.assertEqual(call.argv[-2:], ["--", "--include-ignored"])

    def test_no_cargo_runs_nothing(self):
        ctx = _FakeSuiteCtx(cargo=False)
        suites = h2si.run_suites(ctx)
        self.assertEqual(ctx.calls, [])
        self.assertIsNone(suites.root)
        self.assertIn("--no-cargo", suites.root_skip)

    def test_cargo_missing_is_a_skip_and_a_timeout_an_error(self):
        suites = h2si.run_suites(_FakeSuiteCtx(step_over={"exit_code": None, "stdout": "", "error": "FileNotFoundError: cargo"}))
        self.assertIsNone(suites.root)
        self.assertIn("cargo did not run", suites.root_skip)
        suites = h2si.run_suites(_FakeSuiteCtx(step_over={"exit_code": None, "timed_out": True}))
        self.assertTrue(any("timed out" in e for e in suites.root.errors))


class H1Invariants(unittest.TestCase):
    def test_h1_rows_take_the_h1_suites_patterns_the_convention_and_citations(self):
        run = h2si.parse_cargo(CARGO_OUT, cwd=Path("/R"), repo=Path("/R"))
        inv = h2si.Inventory(rust=[], web={})
        v = h2si.judge_h1_row("SI-13", inv, h2si.Suites(root=run, desktop=None, web=None), patterns=())
        self.assertEqual(v.status, h2core.FAIL)  # si13_lease_timer_fires failed
        self.assertIn("si13_lease_timer_fires", v.reason)
        v = h2si.judge_h1_row("SI-12", inv, h2si.Suites(root=run, desktop=None, web=None), patterns=())
        self.assertEqual(v.status, h2core.FAIL)
        self.assertIn("no test", v.reason)

    def test_the_h1_suites_patterns_are_loaded_from_tests_acceptance(self):
        pats = h2si.h1_patterns(REPO)
        self.assertEqual(sorted(pats, key=lambda k: int(k[3:])), [f"SI-{n}" for n in range(1, 13)])
        self.assertTrue(all(pats[k] for k in pats))


class DocsCheck(unittest.TestCase):
    """AC-H2-14's scripted part: topics found across wrapped lines, links that do not resolve."""

    def setUp(self):
        import ach2_14_docs

        self.docs = ach2_14_docs
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name) / "repo"
        (self.repo / "docs").mkdir(parents=True)
        (self.repo / "SECURITY.md").write_text("# Security\n", encoding="utf-8")

    def _covers(self, text: str, topics) -> h2core.Check:
        (self.repo / "docs" / "guide.md").write_text(text, encoding="utf-8")
        r = h2core.Result("AC-H2-14", "Docs")
        with r.check("covers") as c:
            self.docs._covers(c, self.repo, "docs/guide.md", topics)
        return r.checks[0]

    def test_a_phrase_wrapped_over_two_lines_is_found(self):
        chk = self._covers('Choose **"Check for\n   updates":** "Yes".\n', (("checks", ("Check for updates", '"Yes"')),))
        self.assertEqual((chk.status, chk.reason), (h2core.PASS, ""))

    def test_a_missing_word_names_its_topic_and_the_word(self):
        chk = self._covers("Click More info.\n", (("SmartScreen", ("More info", "Run anyway")),))
        self.assertEqual(chk.status, h2core.FAIL)
        self.assertIn("SmartScreen ('Run anyway' missing)", chk.reason)

    def test_a_missing_guide_fails(self):
        r = h2core.Result("AC-H2-14", "Docs")
        with r.check("covers") as c:
            self.docs._covers(c, self.repo, "docs/absent.md", ())
        self.assertEqual((r.checks[0].status, r.checks[0].reason), (h2core.FAIL, "docs/absent.md does not exist"))

    def _disk_rs(self, **gib) -> None:
        consts = dict(
            FLOOR_GIB=20, IMAGE_ALLOWANCE_GIB=16, TEMPLATES_SHARE_GIB=50, DEFAULT_SHARE_CAP_GIB=90, BLOB_QUOTA_CAP_GIB=20
        )
        consts.update(gib)
        path = self.repo / self.docs.DISK_RS
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(f"/// §8.2.\npub const {k}: u64 = {v};\n\n" for k, v in consts.items()), encoding="utf-8")

    def _disk_check(self, guide: str) -> h2core.Check:
        (self.repo / self.docs.BETA_GUIDE).write_text(guide, encoding="utf-8")
        r = h2core.Result("AC-H2-14", "Docs")
        with r.check("disk") as c:
            self.docs._states_disk_needs(c, self.repo)
        return r.checks[0]

    def test_the_free_space_comes_from_the_app_s_own_disk_arithmetic(self):
        # §8.2: the share, plus the image store and the floor that stays free, plus the hub's blob quota on the hub PC.
        self._disk_rs(IMAGE_ALLOWANCE_GIB=18)
        self.assertEqual(
            self.docs.disk_needs(self.repo),
            {
                "the share the AI chat and transcription need": 50,
                "free space for the AI chat and transcription": 88,
                "free space for the AI chat and transcription on the hub PC": 108,
                "free space for the suggested share": 128,
                "free space for the suggested share on the hub PC": 148,
            },
        )

    def test_the_guide_must_state_each_amount_of_free_space(self):
        self._disk_rs()
        chk = self._disk_check("The chat needs a 50 GiB share: 86 GiB free (106 GiB on the\nhub PC), 126 GiB for more.\n")
        self.assertEqual(
            (chk.status, chk.reason),
            (h2core.FAIL, "docs/beta-guide.md does not state: free space for the suggested share on the hub PC (146 GiB)"),
        )
        chk = self._disk_check("A 50 GiB share: 86 GiB free (106 GiB on the hub PC); 126 GiB, or 146 GiB on the hub PC.\n")
        self.assertEqual((chk.status, chk.reason), (h2core.PASS, ""))

    def test_a_constant_the_check_cannot_read_fails_and_names_it(self):
        (self.repo / "apps/desktop/src-tauri/src/setup").mkdir(parents=True)
        (self.repo / self.docs.DISK_RS).write_text("pub const FLOOR: u64 = 20;\n", encoding="utf-8")
        chk = self._disk_check("86 GiB\n")
        self.assertEqual(
            (chk.status, chk.reason),
            (h2core.FAIL, "apps/desktop/src-tauri/src/setup/disk.rs has no `pub const FLOOR_GIB: u64 = <GiB>;`"),
        )

    def test_an_app_word_the_guides_quote_must_be_in_the_app_s_sources_outside_its_tests(self):
        web, tauri = self.repo / "apps/web/src/pages", self.repo / "apps/desktop/src-tauri/src"
        web.mkdir(parents=True)
        tauri.mkdir(parents=True)
        (web / "chat.page.tsx").write_text("<h1>Private chat</h1>\n", encoding="utf-8")
        (tauri / "flow.rs").write_text('const A: &str = "Create my\\n cloud";\n"Skip for now"\n', encoding="utf-8")
        (web / "chat.test.tsx").write_text('expect("Start the chat")\n', encoding="utf-8")
        (tauri / "tests.rs").write_text('"Join my cloud"\n', encoding="utf-8")
        words = ("Private chat", "Skip for now", "Start the chat", "Join my cloud")
        self.assertEqual(self.docs.missing_app_words(self.repo, words), ["Start the chat", "Join my cloud"])

    def test_an_app_label_that_jsx_wraps_over_two_lines_is_found(self):
        # The formatter wraps JSX text anywhere, and the page shows each run of white space as one space.
        desktop = self.repo / "apps/web/src/desktop"
        desktop.mkdir(parents=True)
        (desktop / "FirstRun.tsx").write_text(
            '<label>\n  <input type="checkbox" /> Share\n            the GPU\n</label>\n', encoding="utf-8"
        )
        self.assertEqual(self.docs.missing_app_words(self.repo, ("Share the GPU", "Share the CPU")), ["Share the CPU"])

    def test_a_label_only_a_rust_cfg_test_item_holds_is_not_in_the_app(self):
        # The tray adds the "…" at run time: the whole label is written out only in the file's own tests.
        src = self.repo / "apps/desktop/src-tauri/src"
        src.mkdir(parents=True)
        (src / "tray.rs").write_text(
            "impl Menu {\n"
            "    #[cfg(test)]\n"
            "    fn fake() -> Self {\n"
            '        Self::new("Pause sharing")\n'
            "    }\n"
            "\n"
            "    fn label(&self) -> String {\n"
            '        let mut label = String::from("Stop sharing");\n'
            "        label.push('…');\n"
            "        label\n"
            "    }\n"
            "}\n"
            "\n"
            "#[cfg(test)]\n"
            "#[allow(clippy::unwrap_used)]\n"
            "mod tests {\n"
            "    #[test]\n"
            "    fn labels() {\n"
            '        assert_eq!(menu().label(), "Stop sharing…");\n'
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        words = ("Stop sharing", "Stop sharing…", "Pause sharing")
        self.assertEqual(self.docs.missing_app_words(self.repo, words), ["Stop sharing…", "Pause sharing"])

    def test_the_app_s_test_helpers_are_not_the_app(self):
        web, tauri = self.repo / "apps/web/src", self.repo / "apps/desktop/src-tauri/src"
        for rel, text in (
            ("testing/fake-app.ts", 'label: "Open P2PC"'),
            ("invite/harness.ts", 'click("Approve")'),
            ("invite/flow.ts", 'export const JOIN = "Join";'),
        ):
            (web / rel).parent.mkdir(parents=True, exist_ok=True)
            (web / rel).write_text(text + "\n", encoding="utf-8")
        for rel, text in (("testkit.rs", '"Reject"'), ("invite/testing.rs", '"Pre-approve"')):
            (tauri / rel).parent.mkdir(parents=True, exist_ok=True)
            (tauri / rel).write_text(text + "\n", encoding="utf-8")
        words = ("Open P2PC", "Approve", "Join", "Reject", "Pre-approve")
        self.assertEqual(self.docs.missing_app_words(self.repo, words), ["Open P2PC", "Approve", "Reject", "Pre-approve"])

    def test_the_quoted_words_check_names_what_the_guide_or_the_app_lacks(self):
        (self.repo / "apps/web/src").mkdir(parents=True)
        (self.repo / "apps/web/src/a.tsx").write_text("Private chat\nCopy invite\n", encoding="utf-8")
        (self.repo / "docs" / "guide.md").write_text('Open **Private\nchat**, then "Send now".\n', encoding="utf-8")
        r = h2core.Result("AC-H2-14", "Docs")
        with r.check("words") as c:
            self.docs._quotes_the_app(c, self.repo, {"docs/guide.md": ("Private chat", "Send now", "Copy invite")})
        chk = r.checks[0]
        self.assertEqual(chk.status, h2core.FAIL)
        self.assertIn("not in the app: docs/guide.md: 'Send now'", chk.reason)
        self.assertIn("not in the guide: docs/guide.md: 'Copy invite'", chk.reason)
        self.assertNotIn("'Private chat'", chk.reason)

    def test_a_quoted_label_is_found_only_as_whole_words(self):
        # "No" is not in "Node", nor "Pause" in "Paused".
        (self.repo / "apps/web/src").mkdir(parents=True)
        (self.repo / "apps/web/src/a.tsx").write_text("<p>Node: Paused</p>\n<b>Yes</b> <b>Pause</b>\n", encoding="utf-8")
        (self.repo / "docs" / "guide.md").write_text("Click **Yes**. The **Node** list shows **Paused**.\n", encoding="utf-8")
        r = h2core.Result("AC-H2-14", "Docs")
        with r.check("words") as c:
            self.docs._quotes_the_app(c, self.repo, {"docs/guide.md": ("Yes", "No", "Pause")})
        self.assertEqual(
            (r.checks[0].status, r.checks[0].reason),
            (
                h2core.FAIL,
                "not in the app: docs/guide.md: 'No'; not in the guide: docs/guide.md: 'No', docs/guide.md: 'Pause'",
            ),
        )

    def test_only_relative_links_that_resolve_nowhere_in_the_repo_are_broken(self):
        (self.repo / "docs" / "other.md").write_text("# Part\n", encoding="utf-8")
        # It exists, but outside the checkout: a link to it would break in the repository.
        (self.repo.parent / "outside.md").write_text("x\n", encoding="utf-8")
        (self.repo / "docs" / "guide.md").write_text(
            "# Here\n\n"
            "[a](other.md) [b](other.md#part) [c](../SECURITY.md) [d](#here) [e](https://example.invalid/x)\n"
            "[f](mailto:someone@example.invalid) [g](missing.md) [h](../../outside.md) [i](../docs/)\n",
            encoding="utf-8",
        )
        self.assertEqual(self.docs.broken_links(self.repo, "docs/guide.md"), ["missing.md", "../../outside.md"])

    def test_a_link_to_a_heading_that_does_not_exist_is_broken(self):
        # GitHub's anchors: lower case, punctuation dropped, spaces as hyphens, "-1" for the second heading of a name.
        # A "#" line inside a code block is no heading.
        (self.repo / "docs" / "cli.md").write_text(
            "# The `p2pc` command line\n\n```sh\n# not a heading\n```\n\n"
            "### `p2pc devices pair [--scopes SCOPE,…] [--cap UNITS]`\n\n## Examples\n\n## Examples\n",
            encoding="utf-8",
        )
        (self.repo / "docs" / "guide.md").write_text(
            "## 6. Add a second PC\n\n"
            "[a](cli.md#the-p2pc-command-line) [b](cli.md#p2pc-devices-pair---scopes-scope---cap-units) "
            "[c](cli.md#examples-1) [d](#6-add-a-second-pc) [e](cli.md#not-a-heading) [f](cli.md#devices-pair) "
            "[g](#add-a-second-pc) [h](cli.md#examples-2)\n",
            encoding="utf-8",
        )
        self.assertEqual(
            self.docs.broken_links(self.repo, "docs/guide.md"),
            ["cli.md#not-a-heading", "cli.md#devices-pair", "#add-a-second-pc", "cli.md#examples-2"],
        )


class RepoCoverage(unittest.TestCase):
    """Spec §15.1: each invariant MUST have a test. Checked on this checkout, without running anything."""

    @classmethod
    def setUpClass(cls):
        cls.inv = h2si.inventory(REPO)

    def test_every_si_h2_row_has_a_test_that_cites_it(self):
        rows = h2si.spec_rows(SPEC_H2.read_text(encoding="utf-8"), "SI-H2-")
        self.assertEqual(rows, [f"SI-H2-{n}" for n in range(1, 25)])
        missing = [r for r in rows if self.inv.cited(r) == ([], [])]
        self.assertEqual(missing, [])

    def test_every_h1_row_has_a_test_by_pattern_convention_or_citation(self):
        h1_spec = (REPO / "docs" / "specs" / "H1-personal-cloud.md").read_text(encoding="utf-8")
        rows = h2si.spec_rows(h1_spec, "SI-")
        self.assertEqual(rows, [f"SI-{n}" for n in range(1, 14)])
        pats = h2si.h1_patterns(REPO)
        missing = [r for r in rows if not h2si.h1_static_candidates(r, self.inv, pats.get(r, ()))]
        self.assertEqual(missing, [])


# --------------------------------------------------------------------------------------------------------------
# AC-H2-3's run with a fake hub and test device (the real ones: RealPairing, below)
# --------------------------------------------------------------------------------------------------------------


class PairingLabels(unittest.TestCase):
    """The ticket and the test device get different labels, so the label that GET /v1/devices lists shows where it
    came from. The hub keeps the label the device sends in its Pair (the ticket's only for a device that sends none,
    gateway/pair.rs), and the web app always sends one, such as "iPhone (Safari)"."""

    def _run(self, listed=lambda seen: seen["device"]):
        """AC-H2-3's run against a fake hub and device that record the labels they are given. The fake hub lists the
        device with ``listed(seen)``: by default the label the device sent, as the hub does."""
        from unittest import mock

        import ach2_03_pair_phones as ac3

        seen: dict = {}
        admin = {"kind": "key", "id": "abcdefghijkl"}

        class Hub:
            sockets = ["127.0.0.1:9"]

            def __init__(self, *args, **kwargs):
                pass

            def start(self):
                pass

            def pairing_ticket(self, label, scopes=None):
                seen["ticket"], seen["scopes"] = label, scopes
                return "a ticket"

            def devices(self):
                row = {"id": "dev_1", "label": listed(seen), "platform": "p2pc-device-test-client"}
                row.update(scopes=seen["scopes"], revoked_at=None, last_seen_at="2026-12-05T12:00:00Z", paired_by=admin)
                return [row]

            def api(self, method, path, body=None, timeout=10):
                return 200, {"principal": admin}

            def stop(self, timeout=10):
                return 0

        class Device:
            def __init__(self, client, ticket, *, label, hub_addrs):
                seen["device"] = label

            def start(self):
                pass

            def wait_for(self, pred, timeout):
                event = {"event": "paired", "device_id": "dev_1"}
                return event if pred(event) else None

            def count(self, kind, **fields):
                return 3

            def wait_until(self, pred, timeout):
                return pred()

            def stderr_tail(self):
                return ""

            def stop(self, timeout=10):
                return 0

        class Ctx(h2context.Context):
            def binary(self, name):
                return Path(name)

        ctx = Ctx(h2context.Options(repo=REPO, bin_dir=REPO / "target" / "debug"))
        try:
            with mock.patch.object(h2local, "LocalHub", Hub), mock.patch.object(h2local, "TestDevice", Device):
                res = ac3.run(ctx)
        finally:
            ctx.close()
        return seen, next(c for c in res.checks if c.name == ac3.DEVICES)

    def test_the_ticket_and_the_device_have_labels_of_their_own_and_the_device_s_is_listed(self):
        seen, listed = self._run()
        self.assertNotEqual(seen["ticket"], seen["device"])
        self.assertEqual(listed.status, h2core.PASS, listed.reason)
        self.assertEqual(listed.evidence["device"]["label"], seen["device"])

    def test_a_device_listed_with_the_ticket_s_label_fails(self):
        seen, listed = self._run(listed=lambda seen: seen["ticket"])
        self.assertEqual(listed.status, h2core.FAIL)
        self.assertIn("the ticket's", listed.reason)


# --------------------------------------------------------------------------------------------------------------
# check-headers.sh against a local server (the headers of deploy/web/_headers, then broken ones)
# --------------------------------------------------------------------------------------------------------------

CHECK_HEADERS = HERE / "check-headers.sh"


def _deployed_headers() -> list[tuple[str, str]]:
    """The ``/*`` block of deploy/web/_headers, which the web app's own tests check against §9.5."""
    out, block = [], False
    for line in (REPO / "deploy" / "web" / "_headers").read_text(encoding="utf-8").splitlines():
        if not line.startswith(" ") and line.strip():
            block = line.strip() == "/*"
            continue
        if block and ":" in line:
            name, value = line.strip().split(":", 1)
            out.append((name.strip(), value.strip()))
    return out


@unittest.skipUnless(
    __import__("shutil").which("curl") and __import__("shutil").which("bash"), "needs curl and bash"
)
class CheckHeaders(unittest.TestCase):
    def setUp(self):
        import http.server
        import threading

        self.headers = _deployed_headers()
        self.status = 200
        test = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                self.send_response(test.status)
                for name, value in test.headers:
                    self.send_header(name, value)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(10)

    def _check(self, *args):
        import os
        import subprocess

        env = {**os.environ, "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"}
        cp = subprocess.run(
            ["bash", str(CHECK_HEADERS), *args], capture_output=True, text=True, timeout=60, env=env, stdin=subprocess.DEVNULL
        )
        return cp.returncode, cp.stdout + cp.stderr

    def _set(self, name, value):
        self.headers = [(n, v) for n, v in self.headers if n.lower() != name.lower()]
        if value is not None:
            self.headers.append((name, value))

    def test_the_committed_headers_pass(self):
        self.assertTrue(any(n == "Content-Security-Policy" for n, _ in self.headers))
        code, out = self._check(self.url, "/pair")
        self.assertEqual(code, 0, out)
        self.assertIn("ok", out)

    def test_a_relay_the_build_must_allow(self):
        code, out = self._check("--relay", "https://*.relay.n0.iroh.link", self.url)
        self.assertEqual(code, 0, out)
        code, out = self._check("--relay", "https://relay.example.invalid", self.url)
        self.assertEqual(code, 1, out)
        self.assertIn("relay.example.invalid", out)

    def test_a_connect_src_that_allows_no_relay_fails(self):
        # §9.5: the build's CSP names its relays. With none, the web app reaches no hub, even with no --relay given.
        csp = dict(self.headers)["Content-Security-Policy"]
        n0 = " https://*.relay.n0.iroh.link wss://*.relay.n0.iroh.link"
        self.assertIn(n0, csp)
        self._set("Content-Security-Policy", csp.replace(n0, ""))
        code, out = self._check(self.url)
        self.assertEqual(code, 1, out)
        self.assertIn("connect-src allows no relay", out)

    def _ac11_headers(self, relays: list[str]) -> h2core.Check:
        """AC-H2-11's headers check, as run.py runs it, against this server."""
        import os
        from unittest import mock

        import ach2_11_security as ac11

        options = h2context.Options(repo=REPO, bin_dir=REPO / "target" / "debug", relays=relays, web_url=self.url)
        ctx = h2context.Context(options)
        res = ctx.begin(ac11.ID, ac11.TITLE)
        with mock.patch.dict(os.environ, {"NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"}):
            ac11._headers_check(res, ctx)
        return res.checks[-1]

    def test_ac_h2_11_with_relay_n0_requires_n0_s_relays_in_the_csp(self):
        import ach2_11_security as ac11

        # The origin the web build allows for n0's relays (apps/web/build/csp.ts).
        self.assertIn(f'["{ac11.N0_RELAYS}"]', (REPO / "apps" / "web" / "build" / "csp.ts").read_text(encoding="utf-8"))
        chk = self._ac11_headers(["n0"])
        self.assertEqual(chk.status, h2core.PASS, chk.reason)
        self.assertIn(f"--relay {ac11.N0_RELAYS}", chk.steps[0].command_text())
        # Our relay instead of n0's: a CSP that the official beta build never sends.
        csp = dict(self.headers)["Content-Security-Policy"]
        self._set("Content-Security-Policy", csp.replace("*.relay.n0.iroh.link", "relay.example.invalid"))
        chk = self._ac11_headers(["n0", "https://relay.example.invalid/"])
        self.assertEqual(chk.status, h2core.FAIL, chk.reason)
        self.assertIn("relay.n0.iroh.link", chk.reason)
        self.assertNotIn("relay.example.invalid", chk.reason)

    def test_each_broken_header_is_named(self):
        csp = dict(self.headers)["Content-Security-Policy"]
        cases = [
            ("Strict-Transport-Security", None, "Strict-Transport-Security"),
            ("Referrer-Policy", "origin", "Referrer-Policy"),
            ("Content-Security-Policy", csp.replace("script-src 'self'", "script-src 'self' 'unsafe-inline'"), "script-src"),
            ("Content-Security-Policy", csp.replace(" wss://*.relay.n0.iroh.link", ""), "connect-src"),
            ("Content-Security-Policy", csp + "; upgrade-insecure-requests", "upgrade-insecure-requests"),
            ("Content-Security-Policy", csp.replace("frame-ancestors 'none'; ", ""), "frame-ancestors"),
        ]
        original = list(self.headers)
        for name, value, needle in cases:
            with self.subTest(needle=needle):
                self.headers = list(original)
                self._set(name, value)
                code, out = self._check(self.url)
                self.assertEqual(code, 1, out)
                self.assertIn(needle, out)

    def test_a_header_sent_twice_fails(self):
        self.headers.append(("X-Content-Type-Options", "nosniff"))
        code, out = self._check(self.url)
        self.assertEqual(code, 1, out)
        self.assertIn("more than once", out)

    def test_a_redirect_or_an_error_status_fails(self):
        self.status = 404
        code, out = self._check(self.url)
        self.assertEqual(code, 1, out)
        self.assertIn("404", out)

    def test_usage_errors_exit_2(self):
        for args in ((), ("ftp://example.invalid",), ("--relay",), ("https://example.invalid", "no-slash")):
            with self.subTest(args=args):
                code, out = self._check(*args)
                self.assertEqual(code, 2, out)

    def test_an_unreachable_origin_exits_2(self):
        import socket

        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        code, out = self._check(f"http://127.0.0.1:{port}")
        self.assertEqual(code, 2, out)


# --------------------------------------------------------------------------------------------------------------
# AC-H2-15's run on a node, with a fake CLI and a fake agent (a real hub on loopback: RealJobDevices, below)
# --------------------------------------------------------------------------------------------------------------

# A stand-in for `p2pc` and for `p2pc-agent`, as one script: it keeps the node's opt-in and the jobs in a JSON file
# and answers as the product does. `mode` makes it misbehave in one way.
_FAKE_NODE = r"""
import json, sys
STATE = {state!r}
REASON = "no node offers device `kvm`: turn it on for a node with `p2pc-agent share set --devices kvm`"
argv = sys.argv[1:]
state = json.load(open(STATE))
state["calls"].append(argv)
mode = state["mode"]
offered = "kvm" in state["devices"] or mode == "other_node"

def done(code=0):
    json.dump(state, open(STATE, "w"))
    sys.exit(code)

if argv[:3] == ["share", "set", "--devices"]:
    state["devices"] = [] if argv[3] == "none" else [argv[3]]
    done(3 if mode == "agent_fails" else 0)
as_json = argv[0] == "--json"
if as_json:
    argv = argv[1:]
command, rest = argv[0], argv[1:]
asks = "--device" in rest[: rest.index("--")] if "--" in rest else False
if command == "estimate":
    feasible = offered or not asks
    answer = {{"feasible": feasible, "matching_nodes": int(feasible), "would_queue": not feasible, "units_per_hour": 1000}}
    if not feasible:
        answer["reason"] = REASON
    print(json.dumps(answer))
    done()
if command == "run" and "--detach" in rest:
    job = "job_%d" % (len(state["jobs"]) + 1)
    state["jobs"][job] = {{"asks": asks, "cancelled": False}}
    print(json.dumps({{"id": job, "status": "queued", "spec": {{"resources": {{"devices": ["kvm"] if asks else []}}}}}}))
    done()
if command == "run":
    if asks and not offered:
        sys.stderr.write("the job stayed queued\n")
        done(124)
    if asks or mode == "leak":
        print("11" if mode == "wrong_version" else "12")
        done()
    sys.stderr.write("FileNotFoundError: [Errno 2] No such file or directory: '/dev/kvm'\n")
    done(1)
if command == "status":
    job = state["jobs"][rest[0]]
    answer = {{"id": rest[0], "status": "queued", "attempt": 1}}
    if job["cancelled"]:
        answer["status"] = "cancelled"
    elif offered and mode != "never_runs":
        answer["status"] = "succeeded"
    else:
        answer["reason_code"] = "no_matching_node" if mode == "wrong_reason" else "device_not_offered"
        answer["reason"] = REASON
    print(json.dumps(answer))
    done()
if command == "logs":
    print("12")
    done()
if command == "cancel":
    state["jobs"][rest[0]]["cancelled"] = True
    done()
sys.stderr.write("fake: unknown command %r\n" % (argv,))
done(125)
"""


class JobDevicesOnANode(unittest.TestCase):
    """AC-H2-15 with ``--kvm-agent``: what the harness asks of the CLI and of the node's agent, in which order, and
    what it concludes. The CLI and the agent are a script that answers as the product does."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.state = self.dir / "state.json"
        self.bin = self.dir / "bin"
        self.bin.mkdir()
        self.script = self.dir / "fake_node.py"
        self.script.write_text(_FAKE_NODE.format(state=str(self.state)), encoding="utf-8")
        cli = self.bin / "p2pc"
        cli.write_text(f"#!/bin/sh\nexec {sys.executable} -I {self.script} \"$@\"\n", encoding="utf-8")
        cli.chmod(0o755)

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, mode="ok", devices=()):
        from unittest import mock

        import ach2_15_job_devices as ac15

        self.state.write_text(json.dumps({"mode": mode, "devices": list(devices), "jobs": {}, "calls": []}), encoding="utf-8")
        options = h2context.Options(repo=REPO, bin_dir=self.bin, cargo=False, kvm_agent=[sys.executable, "-I", str(self.script)])
        ctx = h2context.Context(options)
        fast = {"POLL_S": 0.01, "OFFER_WAIT_S": 0.2, "RUN_LIMIT_S": 0.2, "JOB_WAIT_S": 0.2}
        try:
            with mock.patch.multiple(ac15, **fast), mock.patch.dict(os.environ, {"P2PC_API_KEY": FAKE_KEY}):
                res = ac15.run(ctx).finish()
        finally:
            ctx.close()
        self.ac15 = ac15
        self.after = json.loads(self.state.read_text(encoding="utf-8"))
        return res, {c.name: c for c in res.checks}

    def _node_checks(self):
        ac15 = self.ac15
        return (ac15.KVM_JOB, ac15.NO_DEVICE, ac15.TURNED_OFF, ac15.TURNED_ON)

    def test_the_four_parts_of_the_criterion_pass_on_a_node_that_behaves(self):
        res, by_name = self._run()
        for name in self._node_checks():
            self.assertEqual(by_name[name].status, h2core.PASS, f"{name}: {by_name[name].reason}")
        self.assertLessEqual(by_name[self.ac15.TURNED_ON].timings["running_after_s"], 30)
        calls = self.after["calls"]
        # The owner's switch, in the criterion's order: on, off, on again.
        self.assertEqual([c[3] for c in calls if c[:2] == ["share", "set"]], ["kvm", "none", "kvm"])
        # The job of the criterion, word for word, with and without the device.
        probe = ["python3", "-c", "import fcntl,os; print(fcntl.ioctl(os.open('/dev/kvm', os.O_RDWR), 0xAE00))"]
        runs = [c for c in calls if c[0] == "run"]
        self.assertEqual(runs[0], ["run", "--device", "kvm", "--image", self.ac15.IMAGE, "--", *probe])
        self.assertEqual(runs[1], ["run", "--image", self.ac15.IMAGE, "--", *probe])
        self.assertEqual(self.after["devices"], ["kvm"], "the node is left as the criterion found it: opted in")
        # Nothing was passed for the harness to pass on the tests' and the loopback hub's behalf.
        self.assertEqual(res.status, h2core.SKIP)
        # The key never travels in an argument, and the report does not hold it.
        self.assertNotIn(FAKE_KEY, json.dumps(calls))
        self.assertFalse(h2core.contains_secret(json.dumps(res.to_dict())))

    def test_without_kvm_agent_the_node_part_is_a_skip_that_says_how_to_run_it(self):
        from unittest import mock

        import ach2_15_job_devices as ac15

        ctx = h2context.Context(h2context.Options(repo=REPO, bin_dir=self.bin, cargo=False))
        try:
            with mock.patch.multiple(ac15, POLL_S=0.01):
                res = ac15.run(ctx).finish()
        finally:
            ctx.close()
        node = next(c for c in res.checks if c.name == ac15.ON_NODE)
        self.assertEqual(node.status, h2core.SKIP)
        self.assertIn("--kvm-agent", node.reason)
        self.assertFalse(self.state.exists(), "nothing ran")
        self.assertEqual(res.status, h2core.SKIP)

    def test_a_job_that_did_not_ask_and_still_opens_the_device_fails(self):
        _, by_name = self._run(mode="leak")
        self.assertEqual(by_name[self.ac15.KVM_JOB].status, h2core.PASS)
        self.assertEqual(by_name[self.ac15.NO_DEVICE].status, h2core.FAIL)
        self.assertIn("did not ask", by_name[self.ac15.NO_DEVICE].reason)

    def test_another_api_version_fails_and_the_rest_is_not_run(self):
        _, by_name = self._run(mode="wrong_version")
        self.assertEqual(by_name[self.ac15.KVM_JOB].status, h2core.FAIL)
        self.assertIn("12", by_name[self.ac15.KVM_JOB].reason)
        for name in (self.ac15.NO_DEVICE, self.ac15.TURNED_OFF, self.ac15.TURNED_ON):
            self.assertEqual(by_name[name].status, h2core.SKIP, name)
        self.assertEqual([c[3] for c in self.after["calls"] if c[:2] == ["share", "set"]], ["kvm"])

    def test_another_node_that_still_offers_kvm_fails_the_switch_and_the_node_is_opted_in_again(self):
        _, by_name = self._run(mode="other_node")
        off = by_name[self.ac15.TURNED_OFF]
        self.assertEqual(off.status, h2core.FAIL)
        self.assertIn("another node", off.reason)
        self.assertEqual(by_name[self.ac15.TURNED_ON].status, h2core.SKIP)
        self.assertEqual(self.after["devices"], ["kvm"], "turned on again, though the check failed")
        self.assertEqual(self.after["jobs"], {}, "no job was submitted to a hub that would have run it")

    def test_a_queued_job_with_another_reason_code_fails_and_is_cancelled(self):
        _, by_name = self._run(mode="wrong_reason")
        off = by_name[self.ac15.TURNED_OFF]
        self.assertEqual(off.status, h2core.FAIL)
        self.assertIn("device_not_offered", off.reason)
        self.assertEqual(self.after["devices"], ["kvm"])
        self.assertEqual([j["cancelled"] for j in self.after["jobs"].values()], [True])

    def test_a_job_that_does_not_run_within_the_limit_fails_and_is_cancelled(self):
        _, by_name = self._run(mode="never_runs")
        self.assertEqual(by_name[self.ac15.TURNED_OFF].status, h2core.PASS, by_name[self.ac15.TURNED_OFF].reason)
        on = by_name[self.ac15.TURNED_ON]
        self.assertEqual(on.status, h2core.FAIL)
        self.assertIn("did not run within", on.reason)
        self.assertEqual([j["cancelled"] for j in self.after["jobs"].values()], [True])

    def test_an_agent_that_refuses_the_switch_fails_the_first_check(self):
        _, by_name = self._run(mode="agent_fails")
        first = by_name[self.ac15.KVM_JOB]
        self.assertEqual(first.status, h2core.FAIL)
        self.assertIn("share set --devices kvm", first.reason)
        self.assertFalse([c for c in self.after["calls"] if c[0] == "run"], "no job was run")


class JobDevicesModule(unittest.TestCase):
    def test_the_job_is_the_one_the_task_names_and_the_limit_is_the_criterion_s(self):
        import ach2_15_job_devices as ac15

        self.assertEqual(
            ac15.COMMAND,
            ("python3", "-c", "import fcntl,os; print(fcntl.ioctl(os.open('/dev/kvm', os.O_RDWR), 0xAE00))"),
        )
        self.assertEqual((ac15.API_VERSION, ac15.RUN_LIMIT_S), ("12", 30))
        self.assertIn("12 from `KVM_GET_API_VERSION`", ac15.SPEC)
        self.assertIn("within 30 s", ac15.SPEC)
        self.assertEqual(ac15.ROWS, ("SI-H2-23",))

    def test_the_loopback_hub_takes_a_key_of_its_own_per_call(self):
        """``LocalHub.api`` signs with the admin key unless another one is given (a key that lists ``kvm``, one
        that does not)."""
        import inspect

        self.assertIn("key", inspect.signature(h2local.LocalHub.api).parameters)


# --------------------------------------------------------------------------------------------------------------
# Against the real binaries (only with P2PC_ACCEPTANCE_NET=1; skipped, with the build command, when target/debug does
# not hold them)
# --------------------------------------------------------------------------------------------------------------


# --------------------------------------------------------------------------------------------------------------
# AC-H2-17's run on a Linux node, with a fake CLI and a fake node shell
# --------------------------------------------------------------------------------------------------------------

# A stand-in for `p2pc` and for the lab's shell on the node, as one script: it keeps the balloon and the jobs in a
# JSON file and answers as the product does. `mode` makes it misbehave in one way.
_FAKE_LIVE_NODE = r"""
import json, shlex, sys, time
STATE = {state!r}
NODE = {node!r}
BASE, CAP = 8192, 12288
argv = sys.argv[1:]
state = json.load(open(STATE))
state["calls"].append(argv)
mode = state["mode"]

def save():
    json.dump(state, open(STATE, "w"))

def done(code=0):
    save()
    sys.exit(code)

if argv[0] != "--json" and argv[0] != "cancel":
    # The node's shell: one command line, the balloon.
    words = shlex.split(argv[0])
    assert words[:2] == ["python3", "-c"], words
    if mode == "no_memory":
        sys.stderr.write("MemoryError\n")
        done(1)
    mib, hold = int(words[3]), float(words[4])
    state["balloon"] = {{"mib": mib, "until": time.time() + hold}}
    save()
    print("held", flush=True)
    time.sleep(hold)
    sys.exit(0)

balloon = state.get("balloon")
held = balloon is not None and time.time() < balloon["until"]
over = balloon is not None and not held
low = held or (over and mode == "no_rise")
if argv[0] == "cancel":
    state["jobs"][argv[1]]["cancelled"] = True
    done()
command, rest = argv[1], argv[2:]
if command == "machines":
    offered = BASE - balloon["mib"] if low and mode != "no_fall" else BASE
    why = "share" if offered == BASE else ("memory_pressure" if mode == "wrong_reason" else "free_memory")
    inventory = {{"platform": "linux", "offered": {{"cpu": 4.0, "memory_mb": offered, "gpu": 0}}, "battery_paused": False}}
    if mode != "fixed":
        inventory.update(memory_cap_mb=CAP, memory_limited_by=why)
    running = [j for j in state["jobs"].values() if j["pinned"]]
    free = offered - (256 if running and mode != "busy" else 0) - (1024 if mode == "busy" else 0)
    if not state["jobs"] and mode != "busy":
        free = offered
    print(json.dumps({{"id": NODE, "state": "online", "inventory": inventory, "free": {{"cpu": 4.0, "memory_mb": free, "gpu": 0}}}}))
    done()
if command == "run":
    job = "job_%d" % (len(state["jobs"]) + 1)
    words = rest[: rest.index("--")]
    state["jobs"][job] = {{"pinned": "--node" in words, "mem": words[words.index("--mem") + 1], "cancelled": False,
                          "command": rest[rest.index("--") + 1 :]}}
    print(json.dumps({{"id": job, "status": "queued"}}))
    done()
if command == "status":
    job = state["jobs"][rest[0]]
    answer = {{"id": rest[0], "status": "queued", "attempt": 1}}
    if job["cancelled"]:
        answer["status"] = "cancelled"
    elif job["pinned"]:
        answer.update(status="running", node_id=NODE)
        if over:
            answer["status"] = "failed" if mode == "killed" else "succeeded"
        if held and mode == "killed":
            answer["status"] = "failed"
    elif held and mode == "placed_anyway":
        answer.update(status="running", node_id=NODE)
    elif held and mode == "elsewhere":
        answer.update(status="running", node_id="node_other")
    elif held:
        answer.update(reason_code="node_busy" if mode == "busy_reason" else "node_memory_low", reason="short of free memory")
    else:
        answer.update(status="succeeded", node_id=NODE)
    print(json.dumps(answer))
    done()
sys.stderr.write("fake: unknown command %r\n" % (argv,))
done(125)
"""


class LiveCapacityOnANode(unittest.TestCase):
    """AC-H2-17 with ``--live-node`` and ``--live-node-shell``: what the harness asks of the CLI and of the node, and
    what it concludes. The CLI and the node's shell are a script that answers as the product does."""

    NODE = "node_01J00000000000000000000000"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.state = self.dir / "state.json"
        self.bin = self.dir / "bin"
        self.bin.mkdir()
        self.script = self.dir / "fake_live_node.py"
        self.script.write_text(_FAKE_LIVE_NODE.format(state=str(self.state), node=self.NODE), encoding="utf-8")
        cli = self.bin / "p2pc"
        cli.write_text(f"#!/bin/sh\nexec {sys.executable} -I {self.script} \"$@\"\n", encoding="utf-8")
        cli.chmod(0o755)

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, mode="ok", configured=True):
        from unittest import mock

        import ach2_17_live_capacity_real as ac17

        self.state.write_text(json.dumps({"mode": mode, "jobs": {}, "calls": []}), encoding="utf-8")
        node = {"live_node": self.NODE, "live_node_shell": [sys.executable, "-I", str(self.script)]} if configured else {}
        options = h2context.Options(repo=REPO, bin_dir=self.bin, cargo=False, **node)
        ctx = h2context.Context(options)
        fast = {
            "POLL_S": 0.02,
            "FALL_LIMIT_S": 1.0,
            "RISE_LIMIT_S": 1.0,
            "BALLOON_HOLD_S": 1.5,
            "BALLOON_START_S": 10,
            "JOB_SLEEP_S": 1,
            "JOB_START_S": 1.0,
            "JOB_END_SLACK_S": 1.0,
            "REASON_WAIT_S": 0.3,
            "QUEUED_LOOKS": 1,
        }
        try:
            with mock.patch.multiple(ac17, **fast), mock.patch.dict(os.environ, {"P2PC_API_KEY": FAKE_KEY}):
                res = ac17.run(ctx).finish()
        finally:
            ctx.close()
        self.ac17 = ac17
        self.after = json.loads(self.state.read_text(encoding="utf-8"))
        return res, {c.name: c for c in res.checks}

    def _parts(self):
        ac17 = self.ac17
        return (ac17.IDLE, ac17.FALL, ac17.NO_FIT, ac17.RISE, ac17.KEPT_RUNNING)

    def test_the_parts_of_the_criterion_pass_on_a_node_that_behaves(self):
        res, by_name = self._run()
        for name in self._parts():
            self.assertEqual(by_name[name].status, h2core.PASS, f"{name}: {by_name[name].reason}")
        self.assertLessEqual(by_name[self.ac17.FALL].timings["offer_fell_after_s"], 15)
        self.assertLessEqual(by_name[self.ac17.RISE].timings["offer_rose_after_s"], 45)
        calls = self.after["calls"]
        # The balloon: one command line for the node's shell, half of the offer, ending by itself.
        shell = [c for c in calls if c[0] not in ("--json", "cancel")]
        self.assertEqual(len(shell), 1)
        words = shlex.split(shell[0][0])
        self.assertEqual((words[:2], words[2], words[3:]), (["python3", "-c"], self.ac17.BALLOON, ["4096", "1.5"]))
        # The job that runs through it is pinned to the node; the one that no longer fits is not, and asks for what
        # the node offered before (less the first job's reservation).
        jobs = self.after["jobs"]
        self.assertEqual([(j["pinned"], j["mem"], j["command"][0]) for j in jobs.values()], [(True, "256M", "sleep"), (False, "7936M", "true")])
        runs = [c for c in calls if c[:2] == ["--json", "run"]]
        self.assertEqual(runs[0][2:6], ["--detach", "--node", self.NODE, "--image"])
        # Nothing ran the workspace's tests here, and the Windows parts need a person: the criterion is not passed.
        self.assertNotEqual(res.status, h2core.PASS)
        # The key never travels in an argument, and the report does not hold it.
        self.assertNotIn(FAKE_KEY, json.dumps(calls))
        self.assertNotIn(FAKE_KEY, json.dumps(res.to_dict()))

    def test_without_the_options_the_part_on_the_node_is_skipped_with_what_to_pass(self):
        res, by_name = self._run(configured=False)
        node = by_name[self.ac17.ON_NODE]
        self.assertEqual(node.status, h2core.SKIP)
        self.assertIn("--live-node", node.reason)
        self.assertIn("--live-node-shell", node.reason)
        self.assertFalse(self.after["calls"], "nothing was asked of the hub or the node")

    def test_a_node_that_is_not_in_available_mode_or_not_idle_is_not_measured(self):
        for mode, word in (("fixed", "share set --memory available"), ("busy", "not idle")):
            res, by_name = self._run(mode)
            self.assertEqual(by_name[self.ac17.IDLE].status, h2core.FAIL, mode)
            self.assertIn(word, by_name[self.ac17.IDLE].reason)
            for name in self._parts()[1:]:
                self.assertEqual(by_name[name].status, h2core.SKIP, f"{mode}: {name}")
            self.assertFalse([c for c in self.after["calls"] if c[0] != "--json"], "no balloon was started")

    def test_an_offer_that_does_not_fall_or_falls_for_another_reason_fails(self):
        for mode in ("no_fall", "wrong_reason"):
            res, by_name = self._run(mode)
            fall = by_name[self.ac17.FALL]
            self.assertEqual(fall.status, h2core.FAIL, mode)
            self.assertIn("still offers", fall.reason)
            for name in (self.ac17.NO_FIT, self.ac17.RISE, self.ac17.KEPT_RUNNING):
                self.assertEqual(by_name[name].status, h2core.SKIP, f"{mode}: {name}")
            # The job the harness started on the node is not left behind.
            self.assertTrue(self.after["jobs"]["job_1"]["cancelled"])

    def test_a_balloon_that_gets_no_memory_fails_the_fall(self):
        res, by_name = self._run("no_memory")
        fall = by_name[self.ac17.FALL]
        self.assertEqual(fall.status, h2core.FAIL)
        self.assertIn("did not get its memory", fall.reason)
        self.assertIn("MemoryError", fall.reason)

    def test_a_job_placed_on_the_node_while_it_no_longer_fits_fails(self):
        res, by_name = self._run("placed_anyway")
        self.assertEqual(by_name[self.ac17.FALL].status, h2core.PASS, by_name[self.ac17.FALL].reason)
        self.assertEqual(by_name[self.ac17.NO_FIT].status, h2core.FAIL)
        self.assertIn("not queued", by_name[self.ac17.NO_FIT].reason)

    def test_a_job_that_waits_for_another_reason_fails_and_one_that_runs_elsewhere_passes(self):
        res, by_name = self._run("busy_reason")
        self.assertEqual(by_name[self.ac17.NO_FIT].status, h2core.FAIL)
        self.assertIn("node_memory_low", by_name[self.ac17.NO_FIT].reason)
        res, by_name = self._run("elsewhere")
        self.assertEqual(by_name[self.ac17.NO_FIT].status, h2core.PASS, by_name[self.ac17.NO_FIT].reason)
        self.assertIs(by_name[self.ac17.NO_FIT].evidence["ran_on_another_node"], True)

    def test_an_offer_that_stays_low_after_the_balloon_fails_the_rise(self):
        res, by_name = self._run("no_rise")
        self.assertEqual(by_name[self.ac17.NO_FIT].status, h2core.PASS, by_name[self.ac17.NO_FIT].reason)
        self.assertEqual(by_name[self.ac17.RISE].status, h2core.FAIL)
        self.assertIn("still offers", by_name[self.ac17.RISE].reason)

    def test_a_running_job_that_does_not_end_succeeded_fails_and_the_jobs_are_cancelled(self):
        res, by_name = self._run("killed")
        kept = by_name[self.ac17.KEPT_RUNNING]
        self.assertEqual(kept.status, h2core.FAIL)
        self.assertIn("not succeeded", kept.reason)
        # Cleanup: what the harness started and did not see end is cancelled.
        self.assertTrue(self.after["jobs"]["job_1"]["cancelled"])


class LiveCapacityModules(unittest.TestCase):
    def test_the_limits_are_the_criterion_s_and_the_balloon_ends_by_itself(self):
        import ach2_17_live_capacity_real as ac17

        self.assertEqual((ac17.FALL_LIMIT_S, ac17.RISE_LIMIT_S, ac17.BATTERY_LIMIT_S, ac17.POWER_LIMIT_S), (15, 45, 15, 75))
        for words in ("within 15 s (`free_memory`)", "raises the offer within 45 s", "within 15 s and plugging it in clears it within 75 s"):
            self.assertIn(words, ac17.SPEC)
        self.assertEqual(ac17.ROWS, ("SI-H2-24",))
        # The balloon is a program of its own that holds the memory for a fixed time: nothing on the node is left
        # to clean up if the harness stops.
        compile(ac17.BALLOON, "<balloon>", "exec")
        self.assertIn("time.sleep(float(sys.argv[2]))", ac17.BALLOON)
        # The manual parts measure the same limits.
        by_key = {m.key: m for p in ac17.PROTOCOLS for m in p.measures}
        self.assertEqual(
            [by_key[k].max for k in ("windows_fall_s", "windows_rise_s", "battery_paused_s", "power_back_s")], [15, 45, 15, 75]
        )

    def test_ac_h2_16_names_its_integration_test_and_the_invariant(self):
        import ach2_16_live_capacity_fake as ac16

        self.assertEqual(
            ac16.SELECTORS, ("crates/p2pc-server/tests/live_capacity_agent.rs::ac_h2_16_live_capacity_on_a_fake_node",)
        )
        self.assertEqual(ac16.ROWS, ("SI-H2-24",))
        self.assertEqual(ac16.PROTOCOLS, ())
        # The test exists under that name, and is not ignored: the criterion runs it.
        inv = h2si.inventory(REPO)
        path, _, name = ac16.SELECTORS[0].partition("::")
        tests = [t for t in inv.rust if t.file == path and t.name == name]
        self.assertEqual(len(tests), 1)
        self.assertFalse(tests[0].ignored)


class NetworkOptIn(unittest.TestCase):
    def test_the_tests_that_start_a_hub_are_skipped_unless_the_network_is_allowed(self):
        # The hub's and the devices' iroh endpoints look names up, with public DNS-over-HTTPS resolvers when there is
        # no local one: a default run of the self-tests must not start them.
        if os.environ.get("P2PC_ACCEPTANCE_NET") == "1":
            self.skipTest("P2PC_ACCEPTANCE_NET=1: the tests that start a hub run")
        for cls in (RealRevocation, RealPairing, RealJobDevices):
            with self.subTest(cls=cls.__name__):
                self.assertTrue(getattr(cls, "__unittest_skip__", False))
                self.assertIn("P2PC_ACCEPTANCE_NET=1", cls.__unittest_skip_why__)


BIN_DIR = REPO / "target" / "debug"


def _built(*names: str) -> bool:
    return all((BIN_DIR / n).is_file() for n in names)


def _real_context() -> h2context.Context:
    return h2context.Context(h2context.Options(repo=REPO, bin_dir=BIN_DIR))


# The hub and the test devices stay on loopback, but their iroh endpoints look names up: with no local resolver, at
# public DNS-over-HTTPS resolvers. So the tests that start them run only when asked to.
NETWORK_ALLOWED = os.environ.get("P2PC_ACCEPTANCE_NET") == "1"
NETWORK_REASON = (
    "starts a hub and test devices on loopback, whose iroh endpoints look names up (with no local resolver, at public "
    "DNS-over-HTTPS resolvers): set P2PC_ACCEPTANCE_NET=1 to run it"
)


@unittest.skipUnless(NETWORK_ALLOWED, NETWORK_REASON)
@unittest.skipUnless(
    _built("p2pc-server", "p2pc-device-test-client"),
    "needs target/debug/p2pc-server and p2pc-device-test-client: cargo build -p p2pc-server && "
    "cargo build -p p2pc-device --features test-client --bin p2pc-device-test-client",
)
class RealRevocation(unittest.TestCase):
    def test_ac_h2_7_scripted_part_passes_and_its_manual_part_is_not_run(self):
        import ach2_07_revocation as ac7

        ctx = _real_context()
        try:
            res = ac7.run(ctx)
        finally:
            ctx.close()
        by_name = {c.name: c for c in res.checks}
        for name in (ac7.SETUP, ac7.CLOSE, ac7.REFUSED, ac7.UNAFFECTED):
            self.assertEqual(by_name[name].status, h2core.PASS, f"{name}: {by_name[name].reason}")
        self.assertLessEqual(by_name[ac7.CLOSE].timings["connection_closed_after_s"], ac7.LIMIT_S)
        manual = by_name["Revoke the phone in the middle of a chat answer (manual)"]
        self.assertEqual((manual.status, manual.reason), (h2core.MANUAL, h2core.NOT_RUN))
        self.assertEqual(res.status, h2core.MANUAL)
        # Nothing the run wrote down holds the admin key or a ticket.
        self.assertFalse(h2core.contains_secret(json.dumps(res.to_dict())))


@unittest.skipUnless(NETWORK_ALLOWED, NETWORK_REASON)
@unittest.skipUnless(
    _built("p2pc-server", "p2pc-device-test-client"),
    "needs target/debug/p2pc-server and p2pc-device-test-client: cargo build -p p2pc-server && "
    "cargo build -p p2pc-device --features test-client --bin p2pc-device-test-client",
)
class RealPairing(unittest.TestCase):
    def test_ac_h2_3_scripted_part_passes_and_its_manual_parts_are_not_run(self):
        import ach2_03_pair_phones as ac3

        ctx = _real_context()
        try:
            res = ac3.run(ctx)
        finally:
            ctx.close()
        listed = next(c for c in res.checks if c.name == ac3.DEVICES)
        self.assertEqual(listed.status, h2core.PASS, listed.reason)
        # The real hub lists the label the device sent, not the ticket's.
        self.assertEqual(listed.evidence["device"]["label"], ac3.DEVICE_LABEL)
        self.assertNotEqual(ac3.DEVICE_LABEL, ac3.TICKET_LABEL)
        # paired_by is the principal of the admin key that minted the ticket, as GET /v1/whoami names it.
        self.assertEqual(listed.evidence["device"]["paired_by"], listed.evidence["admin"])
        self.assertEqual(listed.evidence["admin"]["kind"], "key")
        manual = [(c.status, c.reason) for c in res.checks if c.name.endswith("(manual)")]
        self.assertEqual(manual, [(h2core.MANUAL, h2core.NOT_RUN)] * len(ac3.PROTOCOLS))
        self.assertEqual(res.status, h2core.MANUAL)
        self.assertFalse(h2core.contains_secret(json.dumps(res.to_dict())))


@unittest.skipUnless(NETWORK_ALLOWED, NETWORK_REASON)
@unittest.skipUnless(_built("p2pc-server"), "needs target/debug/p2pc-server: cargo build -p p2pc-server")
class RealJobDevices(unittest.TestCase):
    def test_ac_h2_15_a_real_hub_takes_kvm_from_the_keys_that_may_ask_and_refuses_the_rest(self):
        import ach2_15_job_devices as ac15

        ctx = h2context.Context(h2context.Options(repo=REPO, bin_dir=BIN_DIR, cargo=False))
        try:
            res = ac15.run(ctx).finish()
        finally:
            ctx.close()
        by_name = {c.name: c for c in res.checks}
        hub = by_name[ac15.LOOPBACK]
        self.assertEqual(hub.status, h2core.PASS, hub.reason)
        self.assertEqual(hub.evidence["jobs_created"], 3)
        self.assertEqual(by_name[ac15.ON_NODE].status, h2core.SKIP)
        self.assertEqual(res.status, h2core.SKIP)
        # Nothing the run wrote down holds the admin key or the keys it created.
        self.assertFalse(h2core.contains_secret(json.dumps(res.to_dict())))

    @unittest.skipUnless(_built("p2pc"), "needs target/debug/p2pc: cargo build -p p2pc-cli")
    def test_ac_h2_15_the_node_part_speaks_the_real_cli_and_a_hub_with_no_node_does_not_pass_it(self):
        """The commands of the part that runs on a node (estimate, run --detach, status, cancel, each with
        ``--device kvm`` where the criterion has it) against the real CLI and a real hub. The hub has no node, so the
        job waits with ``no_matching_node``: that is not the criterion's ``device_not_offered``, and the check fails
        saying so."""
        from unittest import mock

        import ach2_15_job_devices as ac15

        with tempfile.TemporaryDirectory() as tmp:
            agent_log = Path(tmp) / "agent.log"
            agent = [sys.executable, "-I", "-c", "import sys; open(sys.argv[1], 'a').write(' '.join(sys.argv[2:]) + '\\n')", str(agent_log)]
            ctx = h2context.Context(h2context.Options(repo=REPO, bin_dir=BIN_DIR, cargo=False, kvm_agent=agent))
            res = ctx.begin(ac15.ID, ac15.TITLE)
            hub = h2local.LocalHub(BIN_DIR / "p2pc-server", ctx.temp_dir("p2pc-h2-devices-test-"), record=res.record_step)
            try:
                hub.start()
                env = {"P2PC_SERVER": hub.url, "P2PC_API_KEY": hub.key, "P2PC_CONFIG_DIR": str(Path(tmp) / "cli")}
                with mock.patch.dict(os.environ, env), mock.patch.multiple(ac15, POLL_S=0.1, OFFER_WAIT_S=1):
                    node = ac15._Node(ctx, BIN_DIR / "p2pc")
                    session: dict = {}
                    with res.check(ac15.TURNED_OFF) as c:
                        ac15._turned_off(c, node, session)
                    node.cancel(session["job"])
                off = res.checks[-1]
                self.assertEqual(off.evidence["estimate"]["feasible"], False)
                self.assertEqual(off.status, h2core.FAIL)
                self.assertIn("'no_matching_node', not device_not_offered", off.reason)
                self.assertEqual(agent_log.read_text(encoding="utf-8"), "share set --devices none\n")
                status, job = hub.api("GET", f"/v1/jobs/{session['job']}")
                self.assertEqual((status, job["status"]), (200, "cancelled"))
                self.assertEqual(job["spec"]["resources"]["devices"], ["kvm"])
                self.assertEqual(job["spec"]["command"], list(ac15.COMMAND))
            finally:
                hub.stop()
                ctx.close()


if __name__ == "__main__":
    unittest.main()
