import asyncio
import unittest

from electrum.ifa import (IFACycleError, IFADegreeError, IFADepthError,
                          IFANodeBudgetError, IFAResolver, IFASelectorError,
                          IFATimeoutError, IFAValidationError)


class Lookup:
    def __init__(self, values):
        self.values = values
        self.calls = []

    async def __call__(self, identifier):
        self.calls.append(identifier)
        value = self.values[identifier]
        if isinstance(value, BaseException):
            raise value
        return value


class TestIFAResolver(unittest.IsolatedAsyncioTestCase):

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()
        # Electrum's older synchronous tests expect a default event loop.
        asyncio.set_event_loop(asyncio.new_event_loop())

    async def test_direct_and_earlier_import_precedence(self):
        lookup = Lookup({
            'd/root': {
                'import': ['d/one', 'd/two'],
                'ip': ['192.0.2.1'], 'info': None,
            },
            'd/one': {'ip': ['192.0.2.2'], 'txt': 'first', 'info': 'one'},
            'd/two': {'ip': ['192.0.2.3'], 'txt': 'second', 'other': 2},
        })
        result = await IFAResolver(lookup).resolve('d/root')
        self.assertEqual(['192.0.2.1'], result['ip'])
        self.assertEqual('first', result['txt'])
        self.assertEqual(2, result['other'])
        self.assertIsNone(result['info'])  # direct null suppresses imported data
        self.assertNotIn('import', result)
        self.assertEqual(['d/root', 'd/one', 'd/two'], lookup.calls)

    async def test_import_string_array_and_operation_forms(self):
        forms = [
            'd/one',
            ['d/one'],
            [['d/one']],
            [['d/one', '']],
            [['d/one', '', 'ignored', 'also ignored']],
        ]
        for import_value in forms:
            with self.subTest(import_value=import_value):
                lookup = Lookup({
                    'd/root': {'import': import_value},
                    'd/one': {'ip': ['192.0.2.2']},
                })
                result = await IFAResolver(lookup).resolve('d/root')
                self.assertEqual(['192.0.2.2'], result['ip'])

    async def test_recursion_degree_four_is_supported(self):
        values = {'d/four': {'ip': ['192.0.2.4']}}
        for index in range(4):
            values[f'd/{index}'] = {'import': f'd/{index + 1}'}
        values['d/4'] = values.pop('d/four')
        lookup = Lookup(values)
        resolver = IFAResolver(lookup, max_depth=4, max_degree=4)
        result = await resolver.resolve('d/0')
        self.assertEqual(['192.0.2.4'], result['ip'])

    async def test_subdomain_selection_after_nested_imports(self):
        lookup = Lookup({
            'd/root': {'import': [['d/other', 'a.b']]},
            'd/other': {'map': {'b': {'map': {'a': {'import': 'd/target'}}}}},
            'd/target': {'ip': ['192.0.2.9']},
        })
        result = await IFAResolver(lookup).resolve('d/root')
        self.assertEqual(['192.0.2.9'], result['ip'])
        self.assertEqual(['d/root', 'd/other', 'd/target'], lookup.calls)

    async def test_wildcard_and_public_selector(self):
        lookup = Lookup({
            'd/other': {'map': {'b': {'map': {'*': '192.0.2.8'}}}},
        })
        resolver = IFAResolver(lookup)
        result = await resolver.resolve('d/other', selector='a.b')
        self.assertEqual(['192.0.2.8'], result['ip'])

    async def test_map_shorthand_and_immediate_ancestor_precedence(self):
        lookup = Lookup({
            'd/root': {
                'txt': 'direct',
                'map': {
                    'www': '192.0.2.7',
                    '': {'ip': ['192.0.2.6'], 'txt': 'fallback'},
                },
            },
        })
        result = await IFAResolver(lookup).resolve('d/root')
        self.assertEqual('direct', result['txt'])
        self.assertEqual(['192.0.2.6'], result['ip'])
        self.assertEqual(['192.0.2.7'], result['map']['www']['ip'])

    async def test_memoization_and_result_isolation(self):
        lookup = Lookup({
            'd/root': {'import': ['d/shared', 'd/shared']},
            'd/shared': {'ip': ['192.0.2.2']},
        })
        resolver = IFAResolver(lookup)
        result = await resolver.resolve('d/root')
        self.assertEqual(1, lookup.calls.count('d/shared'))
        result['ip'].append('192.0.2.99')
        again = await resolver.resolve('d/shared')
        self.assertEqual(['192.0.2.2'], again['ip'])
        self.assertEqual(1, lookup.calls.count('d/shared'))

    async def test_cycle_depth_node_and_degree_budgets(self):
        with self.subTest('cycle'):
            lookup = Lookup({
                'd/a': {'import': 'd/b'}, 'd/b': {'import': 'd/a'},
            })
            with self.assertRaises(IFACycleError):
                await IFAResolver(lookup).resolve('d/a')

        values = {'d/4': {}}
        for index in range(4):
            values[f'd/{index}'] = {'import': f'd/{index + 1}'}
        with self.subTest('depth'):
            with self.assertRaises(IFADepthError):
                await IFAResolver(Lookup(values), max_depth=3).resolve('d/0')
        with self.subTest('nodes'):
            with self.assertRaises(IFANodeBudgetError):
                await IFAResolver(Lookup(values), max_nodes=3).resolve('d/0')
        with self.subTest('degree'):
            with self.assertRaises(IFADegreeError):
                await IFAResolver(Lookup(values), max_degree=3).resolve('d/0')

    async def test_invalid_objects_imports_and_selectors(self):
        invalid_values = [
            [],
            'not json',
            b'\xff',
            '{"ip":[],"ip":[]}',
            {'import': 1},
            {'import': ['d/a', ['d/b']]},
            {'map': []},
        ]
        for value in invalid_values:
            with self.subTest(value=value):
                with self.assertRaises(IFAValidationError):
                    await IFAResolver(Lookup({'d/root': value})).resolve('d/root')

        for selector in (1, 'a.', '.a', 'a..b'):
            with self.subTest(selector=selector):
                lookup = Lookup({'d/root': {'import': [['d/a', selector]]}, 'd/a': {}})
                with self.assertRaises(IFASelectorError):
                    await IFAResolver(lookup).resolve('d/root')

        lookup = Lookup({'d/root': {'import': [['d/a', 'missing']]}, 'd/a': {}})
        with self.assertRaises(IFASelectorError):
            await IFAResolver(lookup).resolve('d/root')

    async def test_timeout_and_cancellation(self):
        started = asyncio.Event()

        async def waiting_lookup(identifier):
            started.set()
            await asyncio.sleep(60)

        with self.assertRaises(IFATimeoutError):
            await IFAResolver(waiting_lookup).resolve('d/root', timeout=0.01)

        started.clear()
        task = asyncio.create_task(IFAResolver(waiting_lookup).resolve('d/root'))
        await started.wait()
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task


if __name__ == '__main__':
    unittest.main()
