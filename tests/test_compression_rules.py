#!/usr/bin/env python3
"""Legacy-oracle rules retain every byte except explicitly named headings."""
import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('compression_rules', ROOT / 'tools/test-compression.py')
rules = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rules)

GNU = Path('/fixtures/legacy/prog')
PLAIN = Path('/fixtures/plain/prog')


def dump(path, body=b'.debug_info contents:\nentry bytes\n'):
    return (str(path) + ':\tfile format elf64-x86-64\n\n').encode() + body


def fixture(debug=b'AAA', code=b'\x90\xc3'):
    """Tiny gABI metadata fixture, never executed or used as a decoder oracle."""
    data = bytearray(512)
    data[:7] = b'\x7fELF\x02\x01\x01'
    struct.pack_into('<HHIQQQ', data, 16, 2, 62, 1, 0x400000, 0, 64)
    struct.pack_into('<HHHHHH', data, 52, 64, 0, 0, 64, 4, 1)
    names = b'\0.shstrtab\0.text\0.debug_info\0'
    data[320:320 + len(names)] = names
    struct.pack_into('<IIQQQQIIQQ', data, 128, 1, 3, 0, 0, 320, len(names), 0, 0, 1, 0)
    struct.pack_into('<IIQQQQIIQQ', data, 192, names.index(b'.text'), 1, 6, 0x400000, 384, len(code), 0, 0, 1, 0)
    struct.pack_into('<IIQQQQIIQQ', data, 256, names.index(b'.debug_info'), 1, 0, 0, 400, len(debug), 0, 0, 1, 0)
    data[384:384 + len(code)] = code
    data[400:400 + len(debug)] = debug
    return bytes(data)


class CompressionRules(unittest.TestCase):
    def verdict(self, got, reference, identity='same', reference_identity='same'):
        return rules.dump_reference_verdict(0, got, GNU, 0, reference, PLAIN,
                                            identity, reference_identity)

    def test_reference_changes_only_the_first_path_line(self):
        self.assertEqual(self.verdict(dump(GNU), dump(PLAIN)), '')

    def test_changed_sniff_byte_is_a_red_row(self):
        changed = dump(GNU).replace(b'entry bytes', b'entry byteX')
        self.assertEqual(self.verdict(changed, dump(PLAIN)), 'stdout')

    def test_wrong_program_is_red_even_when_the_dump_is_identical(self):
        same = dump(GNU)
        self.assertEqual(rules.dump_reference_verdict(0, same, GNU, 0, same, GNU,
                                                     'program-a', 'program-b'), 'program-identity')

    def test_body_paths_are_not_normalised(self):
        self.assertEqual(self.verdict(dump(GNU, str(GNU).encode()),
                                      dump(PLAIN, str(PLAIN).encode())), 'stdout')

    def test_header_normalisation_never_searches_the_body(self):
        text = b'not a file header\n' + dump(GNU)
        self.assertEqual(rules.header_path(text, GNU), text)

    def test_readelf_title_mapping_preserves_attribute_bytes(self):
        raw = b'Contents of the .zdebug_info section:\n  DW_AT_name: .zdebug_info\n'
        expected = b'Contents of the .debug_info section:\n  DW_AT_name: .zdebug_info\n'
        self.assertEqual(rules.readelf_titles(raw), expected)
        self.assertEqual(rules.readelf_twin_verdict(raw, expected), '')

    def test_bad_mapper_cannot_rewrite_attribute_bytes(self):
        raw = b'Contents of the .zdebug_info section:\n  DW_AT_name: .zdebug_info\n'
        mapper = lambda text: text.replace(b'.zdebug_', b'.debug_')
        self.assertEqual(rules.readelf_twin_verdict(raw, mapper(raw), normalise=mapper),
                         'non-title-mapping')

    def test_unrelated_section_titles_are_unchanged(self):
        text = b'Contents of the .text section:\nnot a title .zdebug_info\n'
        self.assertEqual(rules.readelf_titles(text), text)

    def test_program_identity_ignores_nonallocated_debug_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            a, b, c = (Path(tmp) / name for name in ('a', 'b', 'c'))
            a.write_bytes(fixture())
            b.write_bytes(fixture(debug=b'other debug representation'))
            c.write_bytes(fixture(code=b'\x91\xc3'))
            self.assertEqual(rules.program_key(a), rules.program_key(b))
            self.assertNotEqual(rules.program_key(a), rules.program_key(c))


if __name__ == '__main__':
    unittest.main(verbosity=2)
