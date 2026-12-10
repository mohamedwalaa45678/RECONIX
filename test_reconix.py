import unittest
from pathlib import Path
import tempfile
import reconix

class NormalizationTests(unittest.TestCase):
    def test_host_normalization_and_dedup(self):
        self.assertEqual(reconix.unique_sorted(['API.Example.com.', 'api.example.com', 'WWW.example.com'], reconix.normalize_host),
                         ['api.example.com', 'www.example.com'])

    def test_url_normalization(self):
        self.assertEqual(
            reconix.normalize_url('HTTPS://Example.COM:443/a?z=2&a=1#section'),
            'https://example.com/a?a=1&z=2'
        )

    def test_parameters_are_scoped_to_endpoint(self):
        rows = reconix.extract_parameters([
            'https://example.com/api/user?id=1&token=x',
            'https://example.com/api/user?token=y&id=2',
            'https://example.com/api/order?id=3',
        ])
        self.assertEqual(len(rows), 3)
        self.assertIn('example.com\t/api/user\tid', rows)
        self.assertIn('example.com\t/api/order\tid', rows)

    def test_write_lines_sorts_and_deduplicates(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'clean.txt'
            result = reconix.write_lines(path, ['b', 'a', 'b', ' A '])
            self.assertEqual(result, ['A', 'a', 'b'])
            self.assertEqual(path.read_text(), 'A\na\nb\n')

if __name__ == '__main__':
    unittest.main()
