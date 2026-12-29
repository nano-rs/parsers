#!/usr/bin/env python3
"""Regression checks for the generated mapping declarations (__decl).

A source key or target holding an unmatched bracket must not unbalance the
raw ()[]{} counts that nano's deploy validator takes over the whole VRL, and
the runtime lookup must match whole keys only and consume a key only when its
value is at one of its own targets.
"""
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
import yaml
import residual_spill
from residual_spill import ROOT, decl_literal, generated

BRACKETS = '()[]{}'


class DeclTests(unittest.TestCase):
    def test_raw_bracket_counts_stay_balanced(self):
        # One unmatched bracket per manifest: a set holding all six would balance by accident.
        for char in BRACKETS:
            with self.assertRaises(AssertionError):
                generated({'mappings': {'k': ['t' + char + 'u']}})  # no OCSF path holds a bracket
            for mappings in ({'x' + char + 'y': ['t']},):
                source = generated({'mappings': mappings})
                for opening, closing in ('()', '[]', '{}'):
                    self.assertEqual(source.count(opening), source.count(closing), (char, mappings))

    def test_lookup_whole_keys_under_vector(self):
        keys = ['x' + char + 'y' for char in BRACKETS] + ['a.b c#d', 'plain', 'quo"te', 'back\\slash']
        # A literal dot in a key is declared escaped (~1), as provenance names it.
        mappings = {key.replace('~', '~0').replace('.', '~1'): ['target'] for key in keys}
        near = ['x' + char for char in BRACKETS] + ['plainx', 'xplain', 'a.b c', 'plai']
        cases = [({key: 'v'}, {'target': 'v'}, {}) for key in keys]
        cases += [({key: 'v'}, {'target': 'v'}, {key_name(key): 'v'}) for key in near]
        cases += [({'plain': 'v'}, {'other': 'v'}, {'plain': 'v'})]
        program = residual_spill.prelude() + '\n__source_kv = object!(.source)\n__raw_body = "raw input"\n. = .output\n' + generated({'mappings': mappings})
        with tempfile.TemporaryDirectory(prefix='decl-') as tmp:
            tmp = Path(tmp)
            (tmp/'p.vrl').write_text(program)
            (tmp/'in.json').write_text(''.join(json.dumps({'source': s, 'output': o}) + '\n' for s, o, _ in cases))
            run = subprocess.run(['vector', 'vrl', '--program', str(tmp/'p.vrl'), '--input', str(tmp/'in.json'), '--print-object'],
                                 text=True, capture_output=True, timeout=120)
        self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
        outputs = [json.loads(l) for l in run.stdout.splitlines() if l.startswith('{')]
        self.assertEqual(len(outputs), len(cases))
        for (source, _, expected), out in zip(cases, outputs):
            with self.subTest(source=source):
                self.assertEqual(out.get('unmapped', {}), expected)

    def test_path_clash_names_under_vector(self):
        # NAN-5894: a literal dotted key that clashes with a nested path keeps
        # its dots escaped (a~1b), the name nano's ingest step gives it when no
        # parser runs. Only a name still taken after that gets a _N suffix.
        cases = [
            ({'a.b': 1, 'a': {'b': 2}}, {'a.b': 2, 'a~1b': 1}),
            ({'a': {'b': 2}, 'a.b': 1, 'a.c': 3}, {'a.b': 2, 'a~1b': 1, 'a.c': 3}),
            ({'x': {'a.b': 1}, 'x.a': {'b': 2}}, {'x.a~1b': 1, 'x~1a.b': 2}),
            ({'A.b': 1, 'a': {'b': 2}}, {'a.b': 2, 'a~1b': 1}),
            ({'Foo.BarBaz': 1, 'foo': {'bar_baz': 2}}, {'foo.bar_baz': 2, 'foo~1bar_baz': 1}),
            ({'a.b': {'c.d': 1}, 'a': {'b': {'c': {'d': 2}}}}, {'a.b.c.d': 2, 'a~1b.c~1d': 1}),
            ({'a.b': 1, 'a': {'b': 2}, 'A': {'b': 3}}, {'a.b': 3, 'a.b_2': 2, 'a~1b': 1}),
            ({'a.b': 1, 'a': {'b': 2}, 'a.b_2': 9}, {'a.b': 2, 'a~1b': 1, 'a.b_2': 9}),
            ({'nano.x': 1, 'nano': {'x': 2}}, {'source_nano.x': 2, 'source_nano~1x': 1}),
            ({'nano': {'a.b': 1, 'a': {'b': 2}}}, {'source_nano.a.b': 2, 'source_nano.a~1b': 1}),
            ({'nano.a': {'b': 1}, 'nano': {'a.b': 2}}, {'source_nano.a~1b': 2, 'source_nano~1a.b': 1}),
            # No literal dot: only snake-casing clashes, so the suffix stays.
            ({'userName': 1, 'user_name': 2}, {'user_name': 1, 'user_name_2': 2}),
            # Two flat keys that escape alike: escaping cannot tell them apart.
            ({'userName.x': 1, 'user_name.x': 2}, {'user_name.x': 1, 'user_name.x_2': 2}),
            ({'A.b': 1, 'a.b': 2, 'a': {'b': 3}}, {'a.b': 1, 'a.b_2': 3, 'a.b_3': 2}),
            # No clash: dotted keys keep their plain names.
            ({'plain': 1, 'd.x': 2}, {'plain': 1, 'd.x': 2}),
        ]
        program = residual_spill.prelude() + '\n__source_kv = object!(.source)\n__raw_body = "raw input"\n. = .output\n' + generated({'mappings': {}})
        with tempfile.TemporaryDirectory(prefix='clash-') as tmp:
            tmp = Path(tmp)
            (tmp/'p.vrl').write_text(program)
            (tmp/'in.json').write_text(''.join(json.dumps({'source': s, 'output': {}}) + '\n' for s, _ in cases))
            run = subprocess.run(['vector', 'vrl', '--program', str(tmp/'p.vrl'), '--input', str(tmp/'in.json'), '--print-object'],
                                 text=True, capture_output=True, timeout=120)
        self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
        outputs = [json.loads(l) for l in run.stdout.splitlines() if l.startswith('{')]
        self.assertEqual(len(outputs), len(cases))
        for (source, expected), out in zip(cases, outputs):
            with self.subTest(source=source):
                self.assertEqual(out.get('unmapped', {}), expected)

    def test_colliding_log_keys_keep_every_value_in_bounded_time(self):
        """FRO-992 / NAN-6299: the sender picks the log's keys. Every key in
        `few` snake-cases to one name except `k a b_3`, which already holds a
        suffix the others would take; `many` has 2^11 spellings of one name."""
        spill = generated({'mappings': {}})
        self.assertIn('__next_suffix', spill)
        self.assertIsNone(re.search(r'if includes\(keys\(__residual\), __(?:key|rk)\) \{\n[ ]+for_each', spill))

        few = {'k a b': 'v0', 'k a b_3': 'v1', 'k-a-b': 'v2', 'kA_b': 'v3', 'k_a_b': 'v4'}
        expected_few = {'k_a_b': 'v0', 'k_a_b_3': 'v1', 'k_a_b_2': 'v2', 'k_a_b_4': 'v3', 'k_a_b_5': 'v4'}
        reserved = {
            'nano_operational': 'v0',
            'source_nano_operational': 'v1',
            'source_nano_operational_2': 'v2',
        }
        expected_reserved = {
            'source_nano_operational': 'v1',
            'source_nano_operational_2': 'v2',
            'source_nano_operational_3': 'v0',
        }
        # 2^11 spellings of one name. The cubic scan took minutes; allow 30 s.
        many = {'k' + ''.join('-_'[n >> bit & 1] + 'x' for bit in range(11)): f'v{n}' for n in range(2 ** 11)}
        base = 'k' + '_x' * 11
        expected_many_keys = {base} | {f'{base}_{i}' for i in range(2, len(many) + 1)}

        program = residual_spill.prelude() + '\n__source_kv = object!(.source)\n__raw_body = "raw input"\n. = .output\n' + spill
        with tempfile.TemporaryDirectory(prefix='collide-') as tmp:
            tmp = Path(tmp)
            (tmp / 'p.vrl').write_text(program)
            (tmp / 'in.json').write_text(
                ''.join(json.dumps({'source': s, 'output': {}}) + '\n' for s in (few, reserved, many))
            )
            run = subprocess.run(
                ['vector', 'vrl', '--program', str(tmp / 'p.vrl'), '--input', str(tmp / 'in.json'), '--print-object'],
                text=True, capture_output=True, timeout=30,
            )
        self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
        outputs = [json.loads(l) for l in run.stdout.splitlines() if l.startswith('{')]
        self.assertEqual(len(outputs), 3)
        self.assertEqual(outputs[0].get('unmapped', {}), expected_few)
        self.assertEqual(outputs[1].get('unmapped', {}), expected_reserved)
        spilled_many = outputs[2].get('unmapped', {})
        self.assertEqual(set(spilled_many.keys()), expected_many_keys)
        self.assertEqual(set(spilled_many.values()), set(many.values()))

        # Exercise a generated parser end-to-end to verify regenerated parser.yaml
        # files carry the bounded collision loop.
        parser_vrl = yaml.safe_load((ROOT / 'parsers-ocsf/json_generic/parser.yaml').read_text())['parser_vrl']
        with tempfile.TemporaryDirectory(prefix='collide-parser-') as tmp:
            tmp = Path(tmp)
            (tmp / 'p.vrl').write_text(parser_vrl)
            (tmp / 'in.json').write_text(
                json.dumps({'message': json.dumps({**few, 'level': 30})}) + '\n'
                + json.dumps({'message': json.dumps({'level': 'info', **many})}) + '\n'
            )
            run = subprocess.run(
                ['vector', 'vrl', '--program', str(tmp / 'p.vrl'), '--input', str(tmp / 'in.json'), '--print-object'],
                text=True, capture_output=True, timeout=30,
            )
        self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
        outputs = [json.loads(l) for l in run.stdout.splitlines() if l.startswith('{')]
        self.assertEqual(len(outputs), 2)
        self.assertEqual(
            {k: v for k, v in outputs[0].get('unmapped', {}).items() if k.startswith('k_a_b')},
            expected_few,
        )
        spilled = outputs[1].get('unmapped', {})
        self.assertEqual({k for k in spilled if k.startswith(base)}, expected_many_keys)
        self.assertEqual({v for k, v in spilled.items() if k.startswith(base)}, set(many.values()))

    def test_decl_is_one_literal(self):
        self.assertTrue(decl_literal({'a': ['b']}).startswith('"\\n'))


def key_name(key):
    import field_coverage_check as fcc
    return '.'.join(fcc.snake(part) for part in key.split('.'))


if __name__ == '__main__':
    unittest.main()
