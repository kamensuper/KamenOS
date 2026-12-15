"""Host-only checks against real, pinned M18 records and source, not a VM."""
import argparse
import json
import os
from pathlib import Path
import re
import unittest
from unittest.mock import patch

import probe


class Startup(unittest.TestCase):
    def setUp(self):
        bios = probe.ARCHIVE / "exe-bios-on"
        self.report = json.loads((bios / "application.json").read_bytes())
        self.boot = json.loads((bios / "boot.json").read_bytes())

    def test_archived_firmware_agree(self):
        data = probe.archive()
        self.assertEqual(["bios", "uefi"], [r["firmware"] for r in data["cases"]])
        self.assertTrue(all(not r["xul"] and not r["browser_window"] and
                            not r["local_page"] for r in data["cases"]))

    def test_mixed_or_modified_evidence_fails(self):
        with self.assertRaises(ValueError):
            probe.read_case(probe.ARCHIVE / "exe-uefi-on", "bios", archived=True)
        for key in ("boot", "serial"):
            with self.assertRaises(ValueError):
                probe.checked(b"", self.report[key + "_sha256"], key)
        for target, key, value in (
            (self.boot, "network", True),
            (self.report, "xul", True),
            (self.report["trace"], "blocked_op", "0x0"),
            (self.report["trace"], "entry_returned", True),
            (self.report["trace"], "late_bindings", []),
            (self.report["trace"]["application"], "target", "0x14003aeb0"),
        ):
            with self.subTest(key=key), patch.dict(target, {key: value}):
                with self.assertRaises(ValueError):
                    probe.summarize(self.report, self.boot, "bios")

    def test_existing_replay_only(self):
        for fw in ("bios", "uefi"):
            opts = argparse.Namespace(iso=Path("iso"), case=Path("case"), release=Path("release"),
                                      inputs=Path("inputs"), firmware=fw)
            cmd = probe.run_command(opts)
            self.assertEqual(probe.ROOT / "compat/firefox-acceptance/boot_application.py",
                             probe.GATE)
            self.assertEqual([str(probe.GATE), str(opts.iso.resolve()), str(opts.case.resolve()),
                              "--release", str(opts.release.resolve()), "--inputs",
                              str(opts.inputs.resolve()), "--rdrand"] +
                             (["--uefi"] if fw == "uefi" else []) + ["--replay"], cmd[2:])
        with patch("probe.subprocess.run") as sub, self.assertRaises(ValueError):
            probe.run(argparse.Namespace(mode="boot"))
        sub.assert_not_called()


@unittest.skipUnless(os.environ.get("M19_BUNDLE"), "supply the private M19 bundle for route tests")
class Route(unittest.TestCase):
    def setUp(self):
        self.bundle = Path(os.environ["M19_BUNDLE"])

    def test_route_both_firmware(self):
        checks = probe.archive(self.bundle)
        self.assertEqual(len(checks["source_sha256"]), len(probe.M19_SOURCES))
        self.assertEqual([c["firmware"] for c in checks["cases"]], ["bios", "uefi"])
        for c in checks["cases"]:
            self.assertEqual((c["exe_folder_hresult"], c["blocked_request"], c["transitions"]),
                             ("0x0", probe.REQUEST, 608))
            self.assertFalse(c["xul"] or c["browser_window"] or c["local_page"])

    def test_requery_is_not_the_exe_delay(self):
        case = self.bundle / "evidence/exe/exe-bios-on"
        report = json.loads((case / "route.json").read_bytes())
        boot = json.loads((case / "boot.json").read_bytes())
        trace = report["trace"]
        folder = next(b for b in trace["bindings_before_shell_requery"]
                      if b["symbol"] == probe.FOLDER)
        for obj, key, value in (
            (trace, "blocked_request", probe.REQUEST.replace("mozglue.dll", "firefox.exe")),
            (trace, "shell_requery_returned", True),
            (folder, "caller", "mozglue.dll"),
            (folder, "returned_rax_before_shell_requery", ["0x80004001"]),
            (trace["policy"], "child_process_created", True),
            (trace["policy"], "remote_calls", 1),
            (trace["com"], "com_activation_hresult", "0x0"),
            (trace, "verified_rx_bytes", 0),
            (report, "rejected", []),
            (report, "browser_window", True),
        ):
            with self.subTest(key=key), patch.dict(obj, {key: value}):
                with self.assertRaises(ValueError):
                    probe.summarize(report, boot, "bios", route=True)


class BaselineContract(unittest.TestCase):
    """These checks characterize M18, not a permanent ban on fixing it."""
    def test_folder_flags(self):
        trace = (probe.ROOT / "compat/firefox-acceptance/application_trace.py").read_text()
        provider = (probe.ROOT / "compat/firefox/kwin_ff_folders.c").read_text()
        actual = re.search(r"RCX=BASE\+0x63020,RDX=(0x[0-9a-f]+),R8=0", trace)
        mask = re.search(r"flags&~(0x[0-9a-f]+)u\) return status\(r,F_IMPL\);", provider)
        self.assertIsNotNone(actual)
        self.assertIsNotNone(mask)
        self.assertEqual(int(actual[1], 16) & ~int(mask[1], 16), 0x0100)
        self.assertIn("#define F_IMPL UINT32_C(0x80004001)", provider)

    def test_builtin_permission_conflict(self):
        ff = probe.ROOT / "compat/firefox"
        exe = (ff / "kwin_ff_exe.c").read_text()
        late = (ff / "kwin_ff_late.c").read_text()
        psapi = (ff / "kwin_ff_psapi.c").read_text()
        self.assertIn("#define RO KWIN_VM_R\n", exe)
        self.assertIn("kwin_vm_map(s->n.owner,0x60014000,4096,RO,nt,sizeof nt)", exe)
        self.assertIn("kwin_dll_builtin(r,nt,0x60014000,4096)", exe)
        self.assertIn("#define LATE_RO KWIN_VM_R\n", late)
        self.assertIn("kwin_vm_map(vm,m->base,4096,LATE_RO,m->path,", late)
        self.assertIn("kwin_dll_builtin(graph,m->path,m->base,4096)", late)
        self.assertEqual(re.findall(r'ENTRY\("(\w+\.dll)",0x[0-9a-f]+\)', late),
                         ["winmm.dll", "advapi32.dll", "user32.dll", "ole32.dll", "shell32.dll"])
        self.assertIn("if (m->kind==KWIN_DLL_BUILTIN && !kwin_vm_check(p->vm,base,size,KWIN_VM_R|KWIN_VM_X))",
                      psapi)
        self.assertLess(psapi.index("!inventory(s,p,&v)"), psapi.index("if (r->rax==KFPS_IsWow64Process)"))
        vm = (probe.ROOT / "kernel/kwin_vm.c").read_text()
        self.assertIn("(mapped_perms(m, page) & perms) != perms", vm)
        header = (probe.ROOT / "kernel/kwin_vm.h").read_text()
        self.assertIn("KWIN_VM_R = 1u, KWIN_VM_W = 2u, KWIN_VM_X = 4u", header)
        # One R-- page cannot satisfy kwin_vm_check(..., R|X).
        read, execute = 1, 4
        self.assertNotEqual(read & (read | execute), read | execute)


if __name__ == "__main__":
    unittest.main()
