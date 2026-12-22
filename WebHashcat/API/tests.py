import json

from django.contrib.auth.models import User
from django.test import RequestFactory, TestCase

from Hashcat.models import Hashfile, Session
from Nodes.models import Node
from API.views import api_hashfile_sessions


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
