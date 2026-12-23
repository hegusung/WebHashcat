import json

from django.contrib.auth.models import User
from django.test import RequestFactory, TestCase
from unittest.mock import patch

from Hashcat.models import Hashfile, Session
from Nodes.models import Node
from API.views import api_error_sessions, api_hashfile_sessions, api_running_sessions


class CrackingJobStatusApiTests(TestCase):
    def test_queued_cracking_job_exposes_start_and_cancel_controls(self):
        user = User.objects.create_user(username="owner", password="password")
        hashfile = Hashfile.objects.create(
            owner=user,
            name="hashes",
            hashfile="hashes.list",
            hash_type=0,
            line_count=1,
            username_included=False,
        )
        node = Node.objects.create(
            name="offline-node",
            hostname="127.0.0.1",
            port=443,
            username="node",
            password="password",
        )
        Session.objects.create(
            name="QUEUEDJOB",
            hashfile=hashfile,
            node=node,
            crack_type="dictionary",
            wordlist="words",
            status=Session.STATUS_QUEUED,
            last_error="Node unavailable",
        )

        request = RequestFactory().get(
            "/api/hashfile_sessions",
            {"draw": "1", "hashfile_id": str(hashfile.id)},
        )
        request.user = user

        response = api_hashfile_sessions(request)
        payload = json.loads(response.content)

        self.assertEqual(payload["data"][0]["status"].split(" ", 1)[0], "Queued")
        self.assertIn('"start"', payload["data"][0]["buttons"])
        self.assertIn('"cancel"', payload["data"][0]["buttons"])
    @patch("API.views.HashcatAPI")
    def test_running_job_shows_node_unavailable_when_node_cannot_be_reached(self, hashcat_api):
        user = User.objects.create_user(username="owner", password="password")
        hashfile = Hashfile.objects.create(
            owner=user,
            name="hashes",
            hashfile="hashes.list",
            hash_type=0,
            line_count=1,
            username_included=False,
        )
        node = Node.objects.create(
            name="offline-node",
            hostname="127.0.0.1",
            port=443,
            username="node",
            password="password",
        )
        Session.objects.create(
            name="RUNNINGJOB",
            hashfile=hashfile,
            node=node,
            owner=user,
            crack_type="dictionary",
            wordlist="words",
            status=Session.STATUS_RUNNING,
        )
        hashcat_api.return_value.get_session_info.return_value = None

        request = RequestFactory().get(
            "/api/hashfile_sessions",
            {"draw": "1", "hashfile_id": str(hashfile.id)},
        )
        request.user = user

        response = api_hashfile_sessions(request)
        payload = json.loads(response.content)

        self.assertEqual(payload["data"][0]["status"], "Node unavailable")

        dashboard_request = RequestFactory().get(
            "/api/running_sessions",
            {"draw": "1"},
        )
        dashboard_request.user = user
        dashboard_response = api_running_sessions(dashboard_request)
        dashboard_payload = json.loads(dashboard_response.content)
        self.assertEqual(
            dashboard_payload["data"][0]["remaining"],
            "Node unavailable",
        )
    def test_failed_job_remains_failed_when_node_is_unavailable(self):
        user = User.objects.create_user(username="owner", password="password")
        hashfile = Hashfile.objects.create(
            owner=user,
            name="hashes",
            hashfile="hashes.list",
            hash_type=0,
            line_count=1,
            username_included=False,
        )
        node = Node.objects.create(
            name="offline-node",
            hostname="127.0.0.1",
            port=443,
            username="node",
            password="password",
        )
        Session.objects.create(
            name="FAILEDJOB",
            hashfile=hashfile,
            node=node,
            owner=user,
            crack_type="dictionary",
            wordlist="words",
            status=Session.STATUS_FAILED,
            last_error="Node rejected the session",
        )

        request = RequestFactory().get(
            "/api/hashfile_sessions",
            {"draw": "1", "hashfile_id": str(hashfile.id)},
        )
        request.user = user

        response = api_hashfile_sessions(request)
        payload = json.loads(response.content)

        self.assertEqual(payload["data"][0]["status"].split(" ", 1)[0], "Failed")
    def test_failed_dashboard_exposes_retry_now_for_retryable_error(self):
        user = User.objects.create_user(username="owner", password="password")
        hashfile = Hashfile.objects.create(
            owner=user,
            name="hashes",
            hashfile="hashes.list",
            hash_type=0,
            line_count=1,
            username_included=False,
        )
        node = Node.objects.create(
            name="offline-node",
            hostname="127.0.0.1",
            port=443,
            username="node",
            password="password",
        )
        Session.objects.create(
            name="FAILEDRETRY",
            hashfile=hashfile,
            node=node,
            owner=user,
            crack_type="dictionary",
            wordlist="words",
            status=Session.STATUS_FAILED,
            last_error="Node rejected the session",
            retry_allowed=True,
        )

        request = RequestFactory().get(
            "/api/error_sessions",
            {"draw": "1"},
        )
        request.user = user

        response = api_error_sessions(request)
        payload = json.loads(response.content)

        self.assertIn('"retry"', payload["data"][0]["buttons"])
        self.assertIn("Retry now", payload["data"][0]["buttons"])
    @patch("API.views.HashcatAPI")
    def test_start_requested_offline_job_shows_waiting_for_node(self, hashcat_api):
        user = User.objects.create_user(username="owner", password="password")
        hashfile = Hashfile.objects.create(
            owner=user,
            name="hashes",
            hashfile="hashes.list",
            hash_type=0,
            line_count=1,
            username_included=False,
        )
        node = Node.objects.create(
            name="offline-node",
            hostname="127.0.0.1",
            port=443,
            username="node",
            password="password",
        )
        Session.objects.create(
            name="WAITINGJOB",
            hashfile=hashfile,
            node=node,
            owner=user,
            crack_type="dictionary",
            wordlist="words",
            status=Session.STATUS_UPLOADED,
            start_requested=True,
            uploaded_once=True,
            last_error="Node unavailable",
        )
        hashcat_api.return_value.get_session_info.return_value = None

        request = RequestFactory().get(
            "/api/hashfile_sessions",
            {"draw": "1", "hashfile_id": str(hashfile.id)},
        )
        request.user = user

        response = api_hashfile_sessions(request)
        payload = json.loads(response.content)
        row = payload["data"][0]

        self.assertIn("Start requested", row["status"])
        self.assertIn("waiting for node", row["status"])
        self.assertNotIn("title='Start session'", row["buttons"])
        self.assertIn("title='Cancel session'", row["buttons"])

        dashboard_request = RequestFactory().get(
            "/api/running_sessions",
            {"draw": "1"},
        )
        dashboard_request.user = user

        dashboard_response = api_running_sessions(dashboard_request)
        dashboard_payload = json.loads(dashboard_response.content)

        self.assertEqual(
            dashboard_payload["data"][0]["remaining"],
            "Start requested (waiting for node)",
        )
    @patch("API.views.HashcatAPI")
    def test_queued_start_request_shows_waiting_for_node(self, hashcat_api):
        user = User.objects.create_user(username="owner", password="password")
        hashfile = Hashfile.objects.create(
            owner=user,
            name="hashes",
            hashfile="hashes.list",
            hash_type=0,
            line_count=1,
            username_included=False,
        )
        node = Node.objects.create(
            name="offline-node",
            hostname="127.0.0.1",
            port=443,
            username="node",
            password="password",
        )
        Session.objects.create(
            name="QUEUEDWAITING",
            hashfile=hashfile,
            node=node,
            owner=user,
            crack_type="dictionary",
            wordlist="words",
            status=Session.STATUS_QUEUED,
            start_requested=True,
            availability_failures=1,
            last_error="Node unavailable",
        )
        hashcat_api.return_value.get_session_info.return_value = None

        request = RequestFactory().get(
            "/api/hashfile_sessions",
            {"draw": "1", "hashfile_id": str(hashfile.id)},
        )
        request.user = user

        response = api_hashfile_sessions(request)
        payload = json.loads(response.content)
        row = payload["data"][0]

        self.assertIn("Start requested", row["status"])
        self.assertNotIn("title='Start session'", row["buttons"])
        self.assertIn("Retry now", row["buttons"])
        self.assertIn("Cancel session", row["buttons"])

        dashboard_request = RequestFactory().get(
            "/api/running_sessions",
            {"draw": "1"},
        )
        dashboard_request.user = user
        dashboard_response = api_running_sessions(dashboard_request)
        dashboard_payload = json.loads(dashboard_response.content)

        self.assertEqual(
            dashboard_payload["data"][0]["remaining"],
            "Start requested (waiting for node)",
        )

    @patch("API.views.HashcatAPI")
    def test_pending_uploaded_job_stays_pending_when_node_reports_not_started(self, hashcat_api):
        user = User.objects.create_user(username="owner", password="password")
        hashfile = Hashfile.objects.create(
            owner=user,
            name="hashes",
            hashfile="hashes.list",
            hash_type=0,
            line_count=1,
            username_included=False,
        )
        node = Node.objects.create(
            name="online-node",
            hostname="127.0.0.1",
            port=443,
            username="node",
            password="password",
        )
        Session.objects.create(
            name="UPLOADEDWAITING",
            hashfile=hashfile,
            node=node,
            owner=user,
            crack_type="dictionary",
            wordlist="words",
            status=Session.STATUS_UPLOADED,
            start_requested=True,
            uploaded_once=True,
        )
        hashcat_api.return_value.get_session_info.return_value = {
            "response": "ok",
            "status": "Not started",
            "crack_type": "dictionary",
            "rule": "rule",
            "wordlist": "words",
            "time_estimated": "",
            "progress": 0,
            "speed": "",
            "reason": "",
        }

        request = RequestFactory().get(
            "/api/hashfile_sessions",
            {"draw": "1", "hashfile_id": str(hashfile.id)},
        )
        request.user = user

        response = api_hashfile_sessions(request)
        payload = json.loads(response.content)
        row = payload["data"][0]

        self.assertIn("Start requested", row["status"])
        self.assertNotIn("title='Start session'", row["buttons"])
        self.assertIn("Cancel session", row["buttons"])
