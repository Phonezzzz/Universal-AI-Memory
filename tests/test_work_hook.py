"""Only synthetic local Work events, no configured client."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from uam.dialogue_archive import Scope, Vault


class WorkHookTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name)
        self.cwd = home / 'project'
        self.cwd.mkdir()
        self.root = home / 'vault'
        self.root.mkdir(mode=0o700)
        self.scope = Scope('example', 'chatgpt-work-local', 'fixture', 'main')
        self.cmd = [sys.executable, '-m', 'uam.work_hook', '--root', str(self.root),
                    '--project', 'example', '--account', 'fixture', '--cwd', str(self.cwd),
                    '--session', 'fixture-session']

    def fire(self, name='UserPromptSubmit', ok=True, **fields):
        event = dict(session_id='fixture-session', cwd=str(self.cwd), turn_id='t1',
                     hook_event_name=name, transcript_path='/not/to/be/read')
        event.update(fields)
        result = subprocess.run(self.cmd, input=json.dumps(event), text=True, capture_output=True)
        self.assertEqual(result.returncode, 0 if ok else 1, result.stderr)
        self.assertEqual(result.stdout, '{}\n' if ok else '')
        self.assertNotIn('private', result.stderr)

    def lookup(self, query='private'):
        vault = Vault(self.root)
        try:
            return vault.search(self.scope, query)['items']
        finally:
            vault.close()

    def test_pair_redelivery_and_restart(self):
        for _ in range(2):
            self.fire(prompt='private вопрос')
            self.fire('Stop', last_assistant_message='private ответ')
        rows = self.lookup()
        self.assertEqual([r['role'] for r in rows], ['user', 'assistant'])
        self.assertEqual(rows[1]['parent'], rows[0]['message_id'])
        self.assertFalse(any(r['latest_observed'] for r in rows))
        self.assertFalse(self.lookup('not/to/be/read'))

    def test_more_than_one_turn_and_response_revision(self):
        self.fire(prompt='private')
        self.fire(prompt='private', turn_id='t2')
        self.fire('Stop', last_assistant_message='private A')
        self.fire('Stop', last_assistant_message='private B')
        rows = self.lookup()
        self.assertEqual(len(rows), 4)
        self.assertNotEqual(rows[0]['message_id'], rows[1]['message_id'])
        self.assertEqual(rows[2]['message_id'], rows[3]['message_id'])
        self.assertNotEqual(rows[2]['revision'], rows[3]['revision'])

    def test_scope_and_non_chat_events(self):
        for extra in [dict(session_id='other'), dict(cwd='/'), dict(agent_id='child'),
                      dict(agent_type='worker'), dict(turn_id=None)]:
            self.fire(prompt='private', ok=False, **extra)
        self.fire('PostToolUse', ok=False, prompt='private')
        self.fire('Stop', ok=False, last_assistant_message=None)
        self.fire(prompt='private password=abcdefghijk', ok=False)
        self.assertFalse(self.lookup())

    def test_unpaired_stop_cannot_attach_to_previous_prompt(self):
        self.fire(prompt='private')
        self.fire('Stop', turn_id='other', last_assistant_message='private', ok=False)
        self.assertEqual(len(self.lookup()), 1)

    def test_explicit_folder_opt_in(self):
        self.cmd[-2:] = ['--all-sessions-in-cwd']
        self.fire(prompt='private')
        self.fire(prompt='private', session_id='second')
        self.fire(prompt='private', session_id='second', cwd='/', ok=False)
        self.assertEqual(len(self.lookup()), 2)

    def test_ambiguous_prompt_does_not_authorize_link(self):
        self.fire(prompt='private')
        self.fire(prompt='private changed')
        self.fire('Stop', last_assistant_message='private', ok=False)
        self.assertEqual(len(self.lookup()), 2)

    def test_malformed_event_no_echo(self):
        for raw in ('{"a":"private","a":1}', '{"prompt":"private"', 'private' * 160000):
            result = subprocess.run(self.cmd, input=raw, text=True, capture_output=True)
            self.assertEqual(result.returncode, 1)
            self.assertFalse(result.stdout)
            self.assertNotIn('private', result.stderr)
