#!/usr/bin/env python3
"""Verify frozen report identities; group external ordinary gaps without aliasing."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

ROW_PINS = {
    'firefox-m18': 'd9cf6fa900432d0b6b1eda7559cfd0adaf354d06113c8bbf3bda7881ff92abe4',
    'M19-Launcher-Route': '1149c70814d8881ecd43267a8d927bee0c18da82c77c6dd9c86c03bb2ef8549a',
}
XUL = 'f03eff796427769e02711488eae56fb7fd45a82f408ac84ef013ff79f9f19a17'
CORE = '5f6e702d9a7ae48277aa3b39d050768913a9903e7f39f0c387e88fea07133816'
SLOTS = {'xul.dll': (1798, 535), 'nss3.dll': (266, 1),
         'gkcodecs.dll': (95, 0), 'lgpllibs.dll': (52, 0)}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def verify(report):
    """Report consistency, not a new verification of Mozilla bytes or a boot."""
    profile = report['profile']
    require(report['schema'] == 1 and profile in ROW_PINS and
            report['baseline'] == 'a27f3a930d1dd6ef671d34c9a9d37f27dd81d4bb' and
            report['core_manifest_sha256'] == CORE and report['xul_sha256'] == XUL,
            'unexpected source, specimen or report type')
    require(report['release_signature_checked'] is True, 'rerun inventory.py with --release')
    require(report['launcher_reference_counts'] == {'bundled':160, 'providers':643, 'policy':3}
            and report['scheduled_oracle_pairs'] == 523 and report['launcher_roles_checked'] == 391
            and report['desktop_contracts'] == 160, 'launcher controls changed')
    rows = report['rows']
    digest = sha256(json.dumps(rows, sort_keys=True, separators=(',',':')).encode()).hexdigest()
    require(digest == report['ranked_rows_sha256'] == ROW_PINS[profile], 'ranked inventory changed')
    groups = defaultdict(list)
    gaps = defaultdict(list)
    for row in rows:
        groups[row['image'], row['table']].append(row)
        if row['table'] == 'normal' and row['route'] in ('missing', 'late-only'):
            gaps[row['dll'], row['name']].append(row)
    for image, slots in SLOTS.items():
        for table, count in zip(('normal', 'delay'), slots):
            group = groups[image, table]
            require(sorted(r['index'] for r in group) == list(range(count)), 'lost or repeated slot')
            expected = dict(entries=count,
                            unique_pairs=len({(r['dll'],r['name']) for r in group}),
                            modules=len({r['dll'] for r in group}),
                            ordinals=sum(r['name'].startswith('#') for r in group),
                            routes=Counter(r['route'] for r in group),
                            behavior=Counter(r['behavior'] for r in group),
                            missing_by_module=Counter(r['dll'] for r in group if r['route']=='missing'))
            require(report['summary'][image][table] == expected, 'summary disagrees with '+image+' '+table)
    # Row counts are not distinct operations. A later helper does not fill
    # a normal thunk, and a policy refusal is deliberately not a work item.
    require(Counter(len(group) for group in gaps.values()) == {1:446, 2:69, 3:19, 4:1},
            'ordinary overlap changed')
    primary = groups['xul.dll', 'normal']
    require({r['name'] for r in primary if r['route']=='policy-denial'} ==
            {'CreateProcessW', 'CreateRemoteThread', 'WriteProcessMemory'}, 'check denial classification')
    require(sum(bool(r.get('other_contracts')) for r in primary) == 18, 'alias candidate count changed')
    require({r['name'] for r in groups['xul.dll','delay']
             if r['rank']=='P5-delay-local-page' and r['route']=='missing'} ==
            {'SetWindowPos','GetFontData'}, 'review desktop shortlist')
    return gaps


def compare(before, after):
    require(before['profile'] == 'firefox-m18' and after['profile'] == 'M19-Launcher-Route',
            'expected M18 then M19-Launcher-Route')
    a, b = verify(before), verify(after)
    require(a.keys() == b.keys(), 'ordinary gap set changed')
    delta = {p for p in a if a[p][0]['route'] != b[p][0]['route']}
    require(len(delta) == 10 and all(p[0] == 'advapi32.dll' and a[p][0]['route'] == 'missing'
                                     and b[p][0]['route'] == 'late-only' for p in delta),
            'late-only change differs')
    require(Counter(g[0]['route'] for g in b.values()) == {'late-only': 26, 'missing': 509},
            'M19 route accounting changed')
    return a, b


def write_tsv(before, after):
    print('rank\tdll\tname\tconsumers\tm18\tm19\tother_contracts')
    for pair, group in after.items():
        refs = ','.join(r['image']+':'+str(r['index']) for r in group)
        aliases = ','.join(group[0].get('other_contracts', []))
        print(group[0]['rank'], *pair, refs, before[pair][0]['route'],
              group[0]['route'], aliases, sep='\t')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('m18', type=Path)
    parser.add_argument('m19', type=Path)
    parser.add_argument('--tsv', action='store_true', help='print just the deduplicated ordinary gap list')
    args = parser.parse_args()
    a, b = compare(json.loads(args.m18.read_text()), json.loads(args.m19.read_text()))
    if args.tsv:
        write_tsv(a, b)
    else:
        print('Two frozen reports verified: 2,747 slots each, including 1,798 normal + 535 delay in XUL.')
        print('Four-image ordinary gaps: 645 slots, 535 distinct DLL/name pairs; 89 shared across images.')
        print('M19: 26 late-only candidates and 509 with neither route; 10 gained late helpers only.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, KeyError, TypeError, ValueError) as error:
        sys.exit(f'M19 inventory check failed: {error}')
