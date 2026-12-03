"""PASS/FAIL table shared by the e2e/policy scripts."""
from __future__ import annotations

import sys
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class Checks:
    def __init__(self, title: str):
        self.title, self.rows = title, []

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.rows.append((name, "PASS" if ok else "FAIL", detail))
        return ok

    def run(self, name: str, fn) -> None:
        """Run fn() -> (ok, detail); an exception is a FAIL with its traceback tail as detail."""
        try:
            ok, detail = fn()
        except Exception as e:  # noqa: BLE001
            ok, detail = False, f"{type(e).__name__}: {e} | {traceback.format_exc().splitlines()[-3].strip()}"
        self.check(name, ok, detail)

    def finish(self) -> int:
        w = max([len(r[0]) for r in self.rows] + [4])
        print(f"\n{self.title}\n" + "-" * (w + 60))
        for name, status, detail in self.rows:
            print(f"{status:<5} {name:<{w}}  {detail}")
        failed = sum(r[1] == "FAIL" for r in self.rows)
        print("-" * (w + 60) + f"\n{len(self.rows) - failed}/{len(self.rows)} passed" + (f", {failed} FAILED" if failed else ""))
        sys.stdout.flush()
        return 1 if failed else 0
