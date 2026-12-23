import os
from unittest.mock import Mock, patch

import requests
from django.contrib.auth.models import User
from django.test import TestCase

from Hashcat.models import Hashfile, Session
from Nodes.models import Node
from Utils.hashcat import Hashcat
from Utils.session_coordinator import (
    cancel_session,
    create_session_job,
    dispatch_session,
    reconcile_session,
    request_start,
    retry_session,
)


class CrackingJobCoordinatorTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="owner", password="password")
        self.hashfile = Hashfile.objects.create(
            owner=self.user,
            name="hashes",
            hashfile="hashes.list",
            hash_type=0,
            line_count=1,
            username_included=False,
        )
        self.hashfile_path = os.path.join(
            os.path.dirname(__file__),
            "..",
            "Files",
            "Hashfiles",
            "hashes.list",
        )
        with open(self.hashfile_path, "w", encoding="utf-8") as file:
            file.write("hash\n")
        self.node = Node.objects.create(
            name="offline-node",
            hostname="127.0.0.1",
            port=443,
            username="node",
            password="password",
        )
        self.addCleanup(lambda: os.path.exists(self.hashfile_path) and os.remove(self.hashfile_path))

    @patch("Utils.session_coordinator.HashcatAPI")
    def test_submit_keeps_cracking_job_queued_when_node_is_unavailable(self, hashcat_api):
        hashcat_api.return_value.create_dictionary_session.side_effect = (
            requests.exceptions.ConnectionError()
        )

        session = create_session_job(
            hashfile=self.hashfile,
            node=self.node,
            crack_type="dictionary",
            rule=None,
            wordlist="words",
            mask=None,
            custom_words=[],
            device_type=1,
            brain_mode=0,
            end_timestamp=None,
            hashcat_debug_file=False,
        )

        session.refresh_from_db()

        self.assertEqual(session.status, Session.STATUS_QUEUED)
        self.assertFalse(session.start_requested)
        self.assertEqual(session.availability_failures, 1)
        self.assertNotEqual(session.last_error, "")
        hashcat_api.return_value.create_dictionary_session.assert_called_once()
    @patch("Utils.session_coordinator.HashcatAPI")
    def test_start_request_waits_for_upload_then_starts_once(self, hashcat_api):
        hashcat_api.return_value.create_dictionary_session.side_effect = (
            requests.exceptions.ConnectionError()
        )

        session = create_session_job(
            hashfile=self.hashfile,
            node=self.node,
            crack_type="dictionary",
            rule=None,
            wordlist="words",
            mask=None,
            custom_words=[],
            device_type=1,
            brain_mode=0,
            end_timestamp=None,
            hashcat_debug_file=False,
        )

        request_start(session)
        session.refresh_from_db()

        self.assertTrue(session.start_requested)
        self.assertEqual(session.status, Session.STATUS_QUEUED)

        hashcat_api.return_value.create_dictionary_session.side_effect = None
        hashcat_api.return_value.create_dictionary_session.return_value = {"response": "ok"}
        hashcat_api.return_value.action.return_value = {"response": "ok"}

        dispatch_session(session)
        session.refresh_from_db()

        self.assertEqual(session.status, Session.STATUS_RUNNING)
        hashcat_api.return_value.action.assert_called_once_with(session.name, "start")
    @patch("Utils.session_coordinator.HashcatAPI")
    def test_reconcile_adopts_existing_node_session(self, hashcat_api):
        hashcat_api.return_value.create_dictionary_session.side_effect = (
            requests.exceptions.ConnectionError()
        )

        session = create_session_job(
            hashfile=self.hashfile,
            node=self.node,
            crack_type="dictionary",
            rule=None,
            wordlist="words",
            mask=None,
            custom_words=[],
            device_type=1,
            brain_mode=0,
            end_timestamp=None,
            hashcat_debug_file=False,
        )

        hashcat_api.return_value.get_session_info.return_value = {
            "response": "ok",
            "status": "Not started",
            "crack_type": "dictionary",
            "configuration_hash": session.configuration_hash,
            "progress": 0,
        }

        reconcile_session(session)
        session.refresh_from_db()

        self.assertEqual(session.status, Session.STATUS_UPLOADED)
        hashcat_api.return_value.create_dictionary_session.assert_called_once()
        hashcat_api.return_value.get_session_info.assert_any_call(session.name)
    @patch("Utils.session_coordinator.HashcatAPI")
    def test_running_cracking_job_needs_two_failures_before_interruption(self, hashcat_api):
        session = Session.objects.create(
            name="RUNNINGJOB",
            hashfile=self.hashfile,
            node=self.node,
            crack_type="dictionary",
            wordlist="words",
            status=Session.STATUS_RUNNING,
        )
        hashcat_api.return_value.get_session_info.return_value = None

        reconcile_session(session)
        session.refresh_from_db()

        self.assertEqual(session.status, Session.STATUS_RUNNING)
        self.assertEqual(session.availability_failures, 1)

        reconcile_session(session)
        session.refresh_from_db()

        self.assertEqual(session.status, Session.STATUS_INTERRUPTED)
        self.assertEqual(session.availability_failures, 2)

    @patch("Utils.session_coordinator.HashcatAPI")
    def test_missing_uploaded_node_session_is_terminal(self, hashcat_api):
        session = Session.objects.create(
            name="MISSINGJOB",
            hashfile=self.hashfile,
            node=self.node,
            crack_type="dictionary",
            wordlist="words",
            status=Session.STATUS_UPLOADED,
        )
        hashcat_api.return_value.get_session_info.return_value = {
            "response": "error",
            "message": "This session name doesn't exists",
        }

        reconcile_session(session)
        session.refresh_from_db()

        self.assertEqual(session.status, Session.STATUS_FAILED)
        self.assertEqual(session.last_error, "Node session missing")
        hashcat_api.return_value.action.assert_not_called()
    @patch("Utils.session_coordinator.HashcatAPI")
    def test_cancelled_uploaded_cracking_job_removes_remote_session(self, hashcat_api):
        session = Session.objects.create(
            name="CANCELJOB",
            hashfile=self.hashfile,
            node=self.node,
            crack_type="dictionary",
            wordlist="words",
            status=Session.STATUS_UPLOADED,
        )
        hashcat_api.return_value.remove.return_value = {"response": "ok"}
        hashcat_api.return_value.get_session_info.return_value = {
            "response": "error",
            "code": "session_not_found",
        }

        cancel_session(session)
        session.refresh_from_db()

        self.assertEqual(session.status, Session.STATUS_CANCELLED)
        hashcat_api.return_value.remove.assert_called_once_with(session.name)

    @patch("Utils.session_coordinator.HashcatAPI")
    def test_missing_node_session_is_not_retryable(self, hashcat_api):
        session = Session.objects.create(
            name="MISSINGRETRY",
            hashfile=self.hashfile,
            node=self.node,
            crack_type="dictionary",
            wordlist="words",
            status=Session.STATUS_FAILED,
            last_error="Node session missing",
            retry_allowed=False,
        )

        retry_session(session)
        session.refresh_from_db()

        self.assertEqual(session.status, Session.STATUS_FAILED)
        hashcat_api.return_value.create_dictionary_session.assert_not_called()
    @patch("Utils.session_coordinator.HashcatAPI")
    def test_node_session_configuration_conflict_is_terminal(self, hashcat_api):
        session = Session.objects.create(
            name="CONFLICTJOB",
            hashfile=self.hashfile,
            node=self.node,
            crack_type="dictionary",
            wordlist="words",
            status=Session.STATUS_UPLOADED,
        )
        hashcat_api.return_value.get_session_info.return_value = {
            "response": "ok",
            "status": "Not started",
            "crack_type": "mask",
        }

        reconcile_session(session)
        session.refresh_from_db()

        self.assertEqual(session.status, Session.STATUS_FAILED)
        self.assertEqual(session.last_error, "Session configuration conflict")
        self.assertFalse(session.retry_allowed)
    @patch("Utils.session_coordinator.HashcatAPI")
    def test_paused_cracking_job_stays_paused_after_node_restart(self, hashcat_api):
        session = Session.objects.create(
            name="PAUSEDJOB",
            hashfile=self.hashfile,
            node=self.node,
            crack_type="dictionary",
            wordlist="words",
            status=Session.STATUS_PAUSED,
        )
        hashcat_api.return_value.get_session_info.return_value = {
            "response": "ok",
            "status": "Aborted",
        }

        reconcile_session(session)
        session.refresh_from_db()

        self.assertEqual(session.status, Session.STATUS_PAUSED)
        hashcat_api.return_value.action.assert_not_called()

    @patch("Utils.session_coordinator.HashcatAPI")
    def test_interrupted_cracking_job_resumes_when_node_returns(self, hashcat_api):
        session = Session.objects.create(
            name="INTERRUPTEDJOB",
            hashfile=self.hashfile,
            node=self.node,
            crack_type="dictionary",
            wordlist="words",
            status=Session.STATUS_INTERRUPTED,
            start_requested=True,
        )
        hashcat_api.return_value.get_session_info.return_value = {
            "response": "ok",
            "status": "Aborted",
        }
        hashcat_api.return_value.action.return_value = {"response": "ok"}

        reconcile_session(session)
        session.refresh_from_db()

        self.assertEqual(session.status, Session.STATUS_RUNNING)
        hashcat_api.return_value.action.assert_called_once_with(session.name, "start")

    @patch("Utils.session_coordinator.HashcatAPI")
    def test_running_cracking_job_expires_and_is_stopped(self, hashcat_api):
        session = Session.objects.create(
            name="EXPIREDJOB",
            hashfile=self.hashfile,
            node=self.node,
            crack_type="dictionary",
            wordlist="words",
            status=Session.STATUS_RUNNING,
            end_timestamp=1,
        )
        hashcat_api.return_value.action.return_value = {"response": "ok"}
        hashcat_api.return_value.get_session_info.return_value = {
            "response": "ok",
            "status": "Running",
            "crack_type": "dictionary",
        }

        reconcile_session(session)
        session.refresh_from_db()

        self.assertEqual(session.status, Session.STATUS_EXPIRED)
        hashcat_api.return_value.action.assert_called_once_with(session.name, "quit")

    def test_deleting_node_cancels_assigned_cracking_jobs(self):
        session = Session.objects.create(
            name="NODEDELETEJOB",
            hashfile=self.hashfile,
            node=self.node,
            crack_type="dictionary",
            wordlist="words",
            status=Session.STATUS_QUEUED,
        )

        self.node.delete()
        session.refresh_from_db()

        self.assertEqual(session.status, Session.STATUS_CANCELLED)
        self.assertIsNone(session.node)
        self.assertEqual(session.last_error, "Assigned node deleted")
    @patch("Utils.tasks.reconcile_session")
    def test_scheduler_reconciles_non_terminal_cracking_jobs(self, reconcile):
        queued = Session.objects.create(
            name="SCHEDULEDQUEUED",
            hashfile=self.hashfile,
            node=self.node,
            crack_type="dictionary",
            wordlist="words",
            status=Session.STATUS_QUEUED,
        )
        Session.objects.create(
            name="SCHEDULEDFAILED",
            hashfile=self.hashfile,
            node=self.node,
            crack_type="dictionary",
            wordlist="words",
            status=Session.STATUS_FAILED,
        )

        from Utils.tasks import reconcile_sessions_task

        reconcile_sessions_task()

        reconcile.assert_called_once_with(queued)
    @patch("Utils.session_coordinator.HashcatAPI")
    def test_permanent_dispatch_error_allows_manual_retry(self, hashcat_api):
        hashcat_api.return_value.create_dictionary_session.return_value = {
            "response": "error",
            "message": "Missing wordlist",
        }

        session = create_session_job(
            hashfile=self.hashfile,
            node=self.node,
            crack_type="dictionary",
            rule=None,
            wordlist="words",
            mask=None,
            custom_words=[],
            device_type=1,
            brain_mode=0,
            end_timestamp=None,
            hashcat_debug_file=False,
        )

        session.refresh_from_db()
        self.assertEqual(session.status, Session.STATUS_FAILED)
        self.assertTrue(session.retry_allowed)

        hashcat_api.return_value.create_dictionary_session.return_value = {"response": "ok"}
        retry_session(session)
        session.refresh_from_db()

        self.assertEqual(session.status, Session.STATUS_UPLOADED)
        self.assertEqual(hashcat_api.return_value.create_dictionary_session.call_count, 2)
    @patch("Utils.session_coordinator.HashcatAPI")
    def test_missing_source_hashfile_cancels_cracking_job_without_upload(self, hashcat_api):
        os.remove(self.hashfile_path)

        session = create_session_job(
            hashfile=self.hashfile,
            node=self.node,
            crack_type="dictionary",
            rule=None,
            wordlist="words",
            mask=None,
            custom_words=[],
            device_type=1,
            brain_mode=0,
            end_timestamp=None,
            hashcat_debug_file=False,
        )

        self.assertEqual(session.status, Session.STATUS_CANCELLED)
        self.assertEqual(session.last_error, "Source hashfile deleted")
        hashcat_api.return_value.create_dictionary_session.assert_not_called()
    @patch("Utils.hashcat.HashcatAPI")
    @patch("Utils.hashcat.Lock.objects.select_for_update")
    def test_potfile_sync_skips_cancelled_sessions(self, select_for_update, hashcat_api):
        Session.objects.create(
            name="CANCELLEDPOT",
            hashfile=self.hashfile,
            node=self.node,
            owner=self.user,
            status=Session.STATUS_CANCELLED,
            potfile_line_retrieved=0,
        )
        Session.objects.create(
            name="ACTIVEPOT",
            hashfile=self.hashfile,
            node=self.node,
            owner=self.user,
            status=Session.STATUS_RUNNING,
            potfile_line_retrieved=0,
        )
        select_for_update.return_value.filter.return_value = []
        hashcat_api.return_value.get_potfile.return_value = None

        Hashcat.update_potfile()

        hashcat_api.assert_called_once_with(
            self.node.hostname,
            self.node.port,
            self.node.username,
            self.node.password,
        )
        hashcat_api.return_value.get_potfile.assert_called_once_with("ACTIVEPOT", 0)
