from unittest import TestCase
from unittest.mock import Mock, patch
import os

from hashcat import Hashcat, Session


class HashcatRestoreTests(TestCase):
    def test_interrupted_cracking_job_uses_restore(self):
        session = Session(
            name="RESTOREJOB",
            crack_type="dictionary",
            hash_file="/hashes/input.list",
            pot_file="/hashes/job.potfile",
            hash_mode_id=0,
            wordlist_file="/wordlists/words.wordlist",
            custom_file=None,
            rule_file="/rules/best.rule",
            mask_file=None,
            username_included=False,
            device_type=1,
            brain_mode=0,
            end_timestamp=None,
            output_file=None,
            session_status="Aborted",
            time_started=None,
            progress=0,
            reason="",
        )
        session.hashcat_output_file = "/tmp/hashcat-restore-test.output"
        session.update_session = lambda: None
        process = Mock()
        process.stdout = []
        process.wait.return_value = 0
        process.stderr.read.return_value = b""

        Hashcat.binary = "/usr/bin/hashcat"
        Hashcat.workload_profile = "3"
        Hashcat.brain = {"enabled": "false"}

        with patch.object(Session, "save"), patch(
            "hashcat.subprocess.Popen", return_value=process
        ) as popen:
            session.session_thread()

        command = popen.call_args.args[0]
        self.assertEqual(
            command,
            ["/usr/bin/hashcat", "--session", "RESTOREJOB", "--restore"],
        )
        self.assertNotIn("--restore-position", command)
        self.assertNotIn("-m", command)
        self.assertNotIn("/hashes/input.list", command)
        self.assertNotIn("/wordlists/words.wordlist", command)
        self.assertNotIn("-r", command)
        self.assertNotIn("/rules/best.rule", command)
        self.assertEqual(
            popen.call_args.kwargs["cwd"],
            os.path.dirname(Hashcat.binary),
        )

    def test_reload_preserves_intentional_paused_node_session(self):
        running = Mock(name="running")
        running.name = "RUNNING"
        running.session_status = "Running"
        running.hash_file = "hashes/running.list"
        running.wordlist_file = "wordlists/words.wordlist"
        running.rule_file = "rules/best.rule"
        paused = Mock(name="paused")
        paused.name = "PAUSED"
        paused.session_status = "Paused"

        with patch.object(Session, "select", return_value=[running, paused]):
            with patch.object(Session, "setup"):
                Hashcat.sessions = {}
                Hashcat.reload_sessions()

        self.assertEqual(running.session_status, "Aborted")
        self.assertEqual(paused.session_status, "Paused")
        node_dir = os.path.dirname(os.path.abspath(__file__))
        self.assertEqual(running.hash_file, os.path.join(node_dir, "hashes/running.list"))
        self.assertEqual(
            running.wordlist_file,
            os.path.join(node_dir, "wordlists/words.wordlist"),
        )
        self.assertEqual(running.rule_file, os.path.join(node_dir, "rules/best.rule"))
        running.save.assert_called_once()
        paused.save.assert_not_called()
        self.assertIn("RUNNING", Hashcat.sessions)
        self.assertIn("PAUSED", Hashcat.sessions)
