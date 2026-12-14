import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'collector'))
import olama_edge
import olama_host


class Collectors(unittest.TestCase):
    def test_edge(self):
        data = {'traffic': [
            {'dimensions': {'originResponseStatus': 200, 'cacheStatus': 'dynamic'}, 'count': 21},
            {'dimensions': {'originResponseStatus': 0, 'cacheStatus': 'hit'}, 'count': 7}],
            'events': [{'action': 'block'}, {'action': 'log'}],
            'countries': [{'dimensions': {'clientCountryName': 'JO'}, 'count': 23}]}
        with tempfile.TemporaryDirectory() as directory, patch.object(olama_edge, 'HTTPSConnection') as client, patch.dict(
                os.environ, OLAMA_ZONE='a'*32, OLAMA_TOKEN='token-do-not-log'):
            path = Path(directory) / 'edge.json'
            response = client.return_value.getresponse.return_value
            response.status = 200
            response.read.return_value = json.dumps({'data': {'viewer': {'zones': [data]}}}).encode()
            self.assertTrue(olama_edge.run(path))
            self.assertTrue(olama_edge.run(path))
            snapshot = json.loads(path.read_text())
            self.assertEqual(len(snapshot['rows']), 1)
            row = snapshot['rows'][0]
            self.assertEqual((row['requests'], row['origin'], row['hits'], row['mitigations']), (28, 21, 7, 1))
            response.read.return_value = b'{"errors":[{"message":"token-do-not-log"}]}'
            self.assertFalse(olama_edge.run(path))
            self.assertEqual(json.loads(path.read_text())['rows'], [row])
            self.assertNotIn('token-do-not-log', path.read_text())

    def test_pool(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(olama_host.subprocess, 'run') as run:
            run.return_value.stdout = b'Content-Type: application/json\r\n\r\n{"active processes":2,"total processes":5,"listen queue":1}'
            row = olama_host.sample(directory, None, '/status', 19001)
            self.assertEqual((row['workers'], row['total'], row['queue']), (2, 5, 1))
            path = Path(directory) / 'host.json'
            olama_host.publish(path, row)
            self.assertEqual(json.loads(path.read_text())['history'], [row])


if __name__ == '__main__':
    unittest.main()
