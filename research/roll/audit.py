"""Check Lean's dependency report for the roll study. Run with make verify.
Every study theorem must be audited and use only Lean's standard foundations.
"""

import re
from pathlib import Path


def check():
    allowed = {'propext', 'Quot.sound', 'Classical.choice'}
    expected = set()
    for source in [Path('Roll.lean'), *Path('Roll').glob('*.lean')]:
        contents = source.read_text()
        if re.search(r'\b(sorry|admit|axiom|native_decide)\b', contents):
            raise SystemExit(f'Unexpected proof shortcut in {source}')
        expected.update(re.findall(r'^theorem (\w+)', contents, re.MULTILINE))
    checked = set()
    for line in Path('out/axioms.txt').read_text().splitlines():
        match = re.fullmatch(r"'Roll\.(\w+)' (?:does not depend on any axioms|depends on axioms: \[(.*)\])", line)
        if not match:
            raise SystemExit(f'Unexpected audit output: {line}')
        checked.add(match[1])
        if match[2] and not set(match[2].split(', ')) <= allowed:
            raise SystemExit(f'Unexpected dependency: {line}')
    if not checked or checked != expected:
        raise SystemExit(f'Audit mismatch: {expected ^ checked}')
    print(f'Checked dependencies of {len(checked)} study theorems.')


if __name__ == '__main__':
    check()
