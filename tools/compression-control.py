#!/usr/bin/env python3
"""Deliberately fail a real legacy comparison; its caller must expect exit 1."""
import argparse
import importlib.util
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('compression_control_rules', ROOT / 'tools/test-compression.py')
rules = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rules)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kind', required=True, choices=('dump-byte', 'wrong-program', 'readelf-body'))
    p.add_argument('--got', required=True, type=Path)
    p.add_argument('--reference', type=Path)
    p.add_argument('--got-program', type=Path)
    p.add_argument('--reference-program', type=Path)
    a = p.parse_args()
    got = a.got.read_bytes()
    if a.kind == 'readelf-body':
        raw = got + b'\n  DW_AT_name: .zdebug_control\n'
        mapper = lambda text: text.replace(b'.zdebug_', b'.debug_')
        why = rules.readelf_twin_verdict(raw, mapper(raw), normalise=mapper)
        expected = 'non-title-mapping'
        row = 'compression-readelf-twin control=readelf-body rule=section-titles-only'
    else:
        if a.reference is None or a.got_program is None or a.reference_program is None:
            raise ValueError('dump control needs reference and both program paths')
        reference = a.reference.read_bytes()
        if a.kind == 'dump-byte':
            offset = got.find(b'\n') + 1
            if offset <= 0 or offset >= len(got):
                raise ValueError('dump control needs a header and body')
            changed = bytearray(got)
            changed[offset] ^= 1
            got = bytes(changed)
        why = rules.dump_reference_verdict(0, got, a.got_program, 0, reference,
                                           a.reference_program, rules.program_key(a.got_program),
                                           rules.program_key(a.reference_program))
        expected = 'stdout' if a.kind == 'dump-byte' else 'program-identity'
        row = 'compression-dump-reference control=' + a.kind + ' rule=zdebug-reference-path'
    if why != expected:
        print('CONTROL-INVALID ' + row + ' expected=' + expected + ' observed=' + repr(why))
        return 2
    print('FAIL ' + row + ' reason=' + why)
    return 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError) as error:
        print('CONTROL-INVALID ' + str(error))
        sys.exit(2)
