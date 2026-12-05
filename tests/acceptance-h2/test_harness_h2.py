# SPDX-License-Identifier: Apache-2.0
"""Tests of the H2 acceptance harness itself (stdlib only; no network beyond loopback, no Windows, phone or GPU).

Run with:  python3 -m unittest discover -s tests/acceptance-h2
or, from the repository root, as part of:  uv run --project sdk/python --no-sync pytest -q

The tests that need the product's binaries (a real hub and real test devices on loopback) are skipped, with the command
that builds them, when ``target/debug`` does not hold them.
"""

from __future__ import annotations

import hashlib
import io
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import h2core  # noqa: E402
import h2manual  # noqa: E402
import h2report  # noqa: E402
import h2runner  # noqa: E402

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


if __name__ == "__main__":
    unittest.main()
