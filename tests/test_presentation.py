import base64
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from uam.presentation import export_all, packet_export, render_packet
from uam.store import Store


class PresentationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        self.root = self.path / 'state'
        self.store = Store(self.root, create=True)
        self.call('project/create', {'id':'p', 'title':'Sample', 'description':'Synthetic'})
        self.card = self.call('task/create', {'id':'t','project':'p', 'title':'Проверка', 'goal':'Check CSV', 'criteria':['valid'], 'limits':['no invented values'], 'next_step':'await owner data'})
    def call(self, method, args):
        return self.store.call('owner', method, args)
    def test_packet_preserves_unknown_and_dynamic_markdown_fences(self):
        self.call('operation/intent', {'id':'t', 'expected_epoch':self.card['state_epoch'], 'op_id':'op1', 'kind':'simulator', 'idempotency_key':'k1', 'description':'synthetic receipt pending'})
        packet = self.call('export/packet', {'id':'t'})
        self.assertEqual(len(packet['task']['unknown_operations']), 1)
        self.assertFalse(packet['execution_authority'])
        self.assertFalse(packet['context_complete'])
        dest = self.path / 'packet'
        out = packet_export(packet,dest)
        self.assertEqual(json.loads((dest/'packet.json').read_text()),packet)
        self.assertIn('synthetic receipt pending',(dest/'Task.md').read_text())
        self.assertEqual(out['files']['packet.json']['sha256'],hashlib.sha256((dest/'packet.json').read_bytes()).hexdigest())
        self.assertIn('````text\n```\n![bad](https://example.invalid/x)\n````',render_packet({'sample':'```\n![bad](https://example.invalid/x)'}))
        with self.assertRaises((ValueError,RuntimeError,OSError)):
            packet_export(packet,dest)
    def test_owner_export_preserves_original_excludes_permissions_and_auth(self):
        blob = 'Пример original\n'.encode()
        self.call('artifact/put',{'id':'t','expected_epoch':self.card['state_epoch'],'name':'sample.txt','data_b64':base64.b64encode(blob).decode(),'source':'synthetic fixture'})
        self.call('access/grant',{'scope':'p','principal':'test-agent','permission':'read'})
        (self.root/'auth.json').write_text('{"synthetic-private":"no-export"}')
        dest=self.path/'export'
        m=export_all(self.root,dest)
        self.assertIn('tasks.jsonl',m['files'])
        self.assertIn('artifacts.jsonl',m['files'])
        self.assertNotIn('grants.jsonl',m['files'])
        self.assertNotIn('auth.json',m['files'])
        for name,meta in m['files'].items():
            b=(dest/name).read_bytes()
            self.assertEqual(hashlib.sha256(b).hexdigest(),meta['sha256'])
            self.assertNotIn(b'no-export',b)
            self.assertFalse(name.startswith('knowledge_fts'))
        item=json.loads((dest/'artifacts.jsonl').read_text())
        self.assertEqual(base64.b64decode(item['data']['content']),blob)
        self.assertEqual(item['data']['sha256'],hashlib.sha256(blob).hexdigest())
        self.assertEqual(dest.stat().st_mode & 0o777,0o700)
    def test_packet_refuses_token_prefix(self):
        with self.assertRaises(ValueError):
            packet_export({'sample':'uam1_'+('A'*43)}, self.path/'bad')
        self.assertFalse((self.path/'bad').exists())
