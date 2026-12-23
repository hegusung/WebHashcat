import datetime
import hashlib
import json
import os
import random
import string

import requests
from django.db import transaction

from Hashcat.models import Session
from Utils.hashcatAPI import HashcatAPI


TERMINAL_STATUSES = {
    Session.STATUS_FAILED,
    Session.STATUS_CANCELLED,
    Session.STATUS_EXPIRED,
    Session.STATUS_DONE,
}


def _session_name():
    return "".join(random.choice(string.ascii_uppercase + string.digits) for _ in range(20))
def _configuration_hash(
    hashfile,
    crack_type,
    rule,
    wordlist,
    mask,
    custom_words,
    device_type,
    brain_mode,
    end_timestamp,
    hashcat_debug_file,
):
    configuration = {
        "hashfile_id": hashfile.id,
        "hashfile_name": hashfile.hashfile,
        "hash_type": hashfile.hash_type,
        "crack_type": crack_type,
        "rule": rule,
        "wordlist": wordlist,
        "mask": mask,
        "custom_words": custom_words,
        "device_type": device_type,
        "brain_mode": brain_mode,
        "end_timestamp": end_timestamp,
        "hashcat_debug_file": hashcat_debug_file,
        "username_included": hashfile.username_included,
    }
    encoded = json.dumps(configuration, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def _is_unavailable_error(exc):
    return isinstance(exc, requests.exceptions.RequestException)


def _save_availability_failure(session, message):
    session.status = Session.STATUS_QUEUED
    session.availability_failures += 1
    session.last_error = message
    session.retry_allowed = False
    session.save(
        update_fields=[
            "status",
            "availability_failures",
            "last_error",
            "retry_allowed",
        ]
    )


def _save_permanent_failure(session, message, retry_allowed=True):
    session.status = Session.STATUS_FAILED
    session.last_error = message
    session.retry_allowed = retry_allowed
    session.save(update_fields=["status", "last_error", "retry_allowed"])


def _is_expired(session):
    return (
        session.end_timestamp is not None
        and int(datetime.datetime.now(datetime.timezone.utc).timestamp())
        >= session.end_timestamp
    )


def _create_on_node(session):
    api = HashcatAPI(
        session.node.hostname,
        session.node.port,
        session.node.username,
        session.node.password,
    )

    custom_words = json.loads(session.custom_words)

    if session.crack_type == "dictionary":
        return api.create_dictionary_session(
            session.name,
            session.hashfile,
            session.rule,
            session.wordlist,
            custom_words,
            session.device_type,
            session.brain_mode,
            session.end_timestamp,
            session.hashcat_debug_file,
            session.configuration_hash,
        )

    if session.crack_type == "mask":
        return api.create_mask_session(
            session.name,
            session.hashfile,
            session.mask,
            custom_words,
            session.device_type,
            session.brain_mode,
            session.end_timestamp,
            session.hashcat_debug_file,
            session.configuration_hash,
        )

    raise ValueError("Unsupported cracking type: %s" % session.crack_type)


def _start_uploaded_session(session):
    api = _node_api(session)

    try:
        current = api.get_session_info(session.name)
    except (requests.exceptions.RequestException, OSError, ValueError, LookupError) as exc:
        if _is_unavailable_error(exc):
            _record_reconciliation_failure(
                session,
                str(exc) or "Node unavailable",
                count_for_interruption=False,
            )
            return session

        _save_permanent_failure(session, str(exc))
        return session

    if isinstance(current, dict):
        if current.get("response") == "error":
            _save_permanent_failure(
                session,
                "Node session missing"
                if _is_missing_session(current)
                else current.get("message", "Node rejected status"),
                retry_allowed=not _is_missing_session(current),
            )
            return session

        if _configuration_conflict(session, current):
            _save_permanent_failure(
                session,
                "Session configuration conflict",
                retry_allowed=False,
            )
            return session

        remote_status = current.get("status")
        if remote_status == "Running":
            session.status = Session.STATUS_RUNNING
        elif remote_status == "Paused":
            session.status = Session.STATUS_PAUSED
        elif remote_status == "Done":
            session.status = Session.STATUS_DONE
        elif remote_status == "Error":
            _save_permanent_failure(
                session,
                current.get("reason", "Node reported an error"),
                retry_allowed=True,
            )
            return session
        elif remote_status not in {"Not started", "Aborted"}:
            _save_permanent_failure(
                session,
                "Unknown node session status: %s" % remote_status,
                retry_allowed=False,
            )
            return session
        if remote_status in {"Running", "Paused", "Done"}:
            session.last_error = ""
            session.availability_failures = 0
            session.save(
                update_fields=["status", "last_error", "availability_failures"]
            )
            return session

    try:
        response = api.action(session.name, "start")
    except (requests.exceptions.RequestException, OSError, ValueError, LookupError) as exc:
        if _is_unavailable_error(exc):
            _record_reconciliation_failure(
                session,
                str(exc) or "Node unavailable",
                count_for_interruption=False,
            )
            return session

        _save_permanent_failure(session, str(exc))
        return session

    if response is None:
        _record_reconciliation_failure(
            session,
            "Node unavailable",
            count_for_interruption=False,
        )
        return session

    if response.get("response") == "error":
        _save_permanent_failure(session, response.get("message", "Node rejected start"))
        return session

    session.status = Session.STATUS_RUNNING
    session.availability_failures = 0
    session.last_error = ""
    session.save(update_fields=["status", "availability_failures", "last_error"])
    return session


def _configuration_conflict(session, response):
    return (
        session.configuration_hash
        and response.get("configuration_hash") != session.configuration_hash
    ) or (
        session.crack_type
        and response.get("crack_type")
        and response["crack_type"] != session.crack_type
    )


def _adopt_existing_session(session, response):
    if not isinstance(response, dict):
        return False

    if response.get("response") == "error":
        if _is_missing_session(response):
            return False

        _save_permanent_failure(
            session,
            response.get("message", "Node rejected status"),
            retry_allowed=True,
        )
        return True

    if _configuration_conflict(session, response):
        _save_permanent_failure(
            session,
            "Session configuration conflict",
            retry_allowed=False,
        )
        return True

    remote_status = response.get("status")
    if remote_status == "Error":
        _save_permanent_failure(
            session,
            response.get("reason", "Node session failed"),
            retry_allowed=True,
        )
        return True

    session.status = {
        "Running": Session.STATUS_RUNNING,
        "Paused": Session.STATUS_PAUSED,
        "Done": Session.STATUS_DONE,
        "Aborted": Session.STATUS_INTERRUPTED,
    }.get(remote_status, Session.STATUS_UPLOADED)
    session.availability_failures = 0
    session.last_error = ""
    session.retry_allowed = False
    session.uploaded_once = True
    session.save(
        update_fields=[
            "status",
            "availability_failures",
            "last_error",
            "retry_allowed",
            "uploaded_once",
        ]
    )
    if session.start_requested and session.status in {
        Session.STATUS_UPLOADED,
        Session.STATUS_INTERRUPTED,
    }:
        _start_uploaded_session(session)
    return True


def dispatch_session(session):
    with transaction.atomic():
        session = Session.objects.select_for_update().get(pk=session.pk)
        return _dispatch_session(session)


def _dispatch_session(session):
    if session.status in TERMINAL_STATUSES:
        return session

    if session.status == Session.STATUS_QUEUED:
        if session.hashfile is None:
            session.status = Session.STATUS_CANCELLED
            session.start_requested = False
            session.last_error = "Source hashfile deleted"
            session.save(
                update_fields=["status", "start_requested", "last_error"]
            )
            return session

        source_path = os.path.join(
            os.path.dirname(__file__),
            "..",
            "Files",
            "Hashfiles",
            session.hashfile.hashfile,
        )
        if not os.path.exists(source_path):
            session.status = Session.STATUS_CANCELLED
            session.start_requested = False
            session.last_error = "Source hashfile deleted"
            session.save(
                update_fields=["status", "start_requested", "last_error"]
            )
            return session

    if _is_expired(session):
        return _expire_session(session)

    if session.status == Session.STATUS_UPLOADED:
        if session.start_requested:
            return _start_uploaded_session(session)
        return session

    try:
        existing = _node_api(session).get_session_info(session.name)
    except (requests.exceptions.RequestException, OSError, ValueError, LookupError) as exc:
        if _is_unavailable_error(exc):
            _save_availability_failure(session, str(exc) or "Node unavailable")
            return session

        _save_permanent_failure(session, str(exc))
        return session

    if existing is None:
        _save_availability_failure(session, "Node unavailable")
        return session

    if _adopt_existing_session(session, existing):
        return session

    if (
        session.uploaded_once
        and isinstance(existing, dict)
        and _is_missing_session(existing)
    ):
        _save_permanent_failure(
            session,
            "Node session missing",
            retry_allowed=False,
        )
        return session

    try:
        response = _create_on_node(session)
    except (requests.exceptions.RequestException, OSError, ValueError, LookupError) as exc:
        if _is_unavailable_error(exc):
            _save_availability_failure(session, str(exc) or "Node unavailable")
            return session

        _save_permanent_failure(session, str(exc))
        return session

    if response is None:
        _save_availability_failure(session, "Node unavailable")
        return session

    if response.get("response") == "error":
        _save_permanent_failure(session, response.get("message", "Node rejected job"))
        return session

    session.status = Session.STATUS_UPLOADED
    session.availability_failures = 0
    session.last_error = ""
    session.retry_allowed = False
    session.uploaded_once = True
    session.save(
        update_fields=[
            "status",
            "availability_failures",
            "last_error",
            "retry_allowed",
            "uploaded_once",
        ]
    )

    if _is_expired(session):
        return _expire_session(session)

    if session.start_requested:
        return _start_uploaded_session(session)

    return session


def request_start(session):
    if session.status in TERMINAL_STATUSES:
        return session

    if session.status == Session.STATUS_RUNNING:
        return session

    if session.status == Session.STATUS_PAUSED:
        return user_session_action(session, "resume")

    session.start_requested = True
    session.save(update_fields=["start_requested"])

    if session.status == Session.STATUS_INTERRUPTED:
        return session

    return dispatch_session(session)


def _record_reconciliation_failure(session, message, count_for_interruption=True):
    if count_for_interruption:
        session.availability_failures += 1
    session.last_error = message

    if (
        count_for_interruption
        and session.status == Session.STATUS_RUNNING
        and session.availability_failures >= 2
    ):
        session.status = Session.STATUS_INTERRUPTED

    session.save(
        update_fields=["status", "availability_failures", "last_error"]
    )


def _is_missing_session(response):
    if not response or response.get("response") != "error":
        return False

    message = str(response.get("message", "")).lower()
    return (
        response.get("code") == "session_not_found"
        or "doesn't exist" in message
        or "doesnt exist" in message
        or "not found" in message
        or "inexistant" in message
    )


def _expire_session(session):
    if session.status not in {
        Session.STATUS_RUNNING,
        Session.STATUS_PAUSED,
        Session.STATUS_INTERRUPTED,
        Session.STATUS_UPLOADED,
    }:
        session.status = Session.STATUS_EXPIRED
        session.expiry_pending = False
        session.last_error = "Job deadline passed"
        session.save(update_fields=["status", "expiry_pending", "last_error"])
        return session

    if session.node is None:
        session.status = Session.STATUS_EXPIRED
        session.expiry_pending = False
        session.last_error = "Job deadline passed"
        session.save(update_fields=["status", "expiry_pending", "last_error"])
        return session

    identity_matches = _remote_identity_matches(session)
    if identity_matches is False:
        session.status = Session.STATUS_FAILED
        session.expiry_pending = False
        session.retry_allowed = False
        session.last_error = "Session configuration conflict"
        session.save(
            update_fields=[
                "status",
                "expiry_pending",
                "retry_allowed",
                "last_error",
            ]
        )
        return session

    if identity_matches is None:
        session.expiry_pending = True
        session.last_error = "Job deadline passed; stop pending"
        session.save(update_fields=["expiry_pending", "last_error"])
        return session

    try:
        response = _node_api(session).action(session.name, "quit")
    except (requests.exceptions.RequestException, OSError, ValueError, LookupError):
        response = None

    stopped = response is not None and (
        response.get("response") != "error" or _is_missing_session(response)
    )
    if stopped:
        session.status = Session.STATUS_EXPIRED
        session.expiry_pending = False
        session.last_error = "Job deadline passed"
    else:
        session.expiry_pending = True
        session.last_error = "Job deadline passed; stop pending"

    session.save(update_fields=["status", "expiry_pending", "last_error"])
    return session


def reconcile_session(session):
    with transaction.atomic():
        session = Session.objects.select_for_update().get(pk=session.pk)
        return _reconcile_session_locked(session)


def _reconcile_session_locked(session):
    if session.status in TERMINAL_STATUSES:
        return session

    if _is_expired(session) or session.expiry_pending:
        if session.node is not None:
            try:
                current = _node_api(session).get_session_info(session.name)
            except (requests.exceptions.RequestException, OSError, ValueError, LookupError):
                current = None
            if (
                isinstance(current, dict)
                and current.get("response") != "error"
                and current.get("status") == "Done"
            ):
                session.status = Session.STATUS_DONE
                session.expiry_pending = False
                session.last_error = ""
                session.save(
                    update_fields=["status", "expiry_pending", "last_error"]
                )
                return session
        return _expire_session(session)

    api = _node_api(session)
    if api is None:
        _save_permanent_failure(
            session,
            "Assigned node missing",
            retry_allowed=False,
        )
        return session

    try:
        response = api.get_session_info(session.name)
    except (requests.exceptions.RequestException, OSError, ValueError, LookupError) as exc:
        if _is_unavailable_error(exc):
            _record_reconciliation_failure(
                session, str(exc) or "Node unavailable"
            )
            return session

        _save_permanent_failure(session, str(exc))
        return session

    if response is None:
        _record_reconciliation_failure(session, "Node unavailable")
        return session

    if response.get("response") == "error":
        if session.status == Session.STATUS_QUEUED and _is_missing_session(response):
            return _dispatch_session(session)

        if _is_missing_session(response):
            _save_permanent_failure(
                session,
                "Node session missing",
                retry_allowed=False,
            )
        else:
            _save_permanent_failure(
                session,
                response.get("message", "Node rejected status"),
                retry_allowed=True,
            )
        return session

    if _configuration_conflict(session, response):
        _save_permanent_failure(
            session,
            "Session configuration conflict",
            retry_allowed=False,
        )
        return session

    session.availability_failures = 0
    session.last_error = ""
    session.retry_allowed = False
    session.uploaded_once = True
    remote_status = response.get("status")
    if remote_status == "Running":
        session.start_requested = True

    if remote_status == "Not started":
        session.status = Session.STATUS_UPLOADED
        session.save(
            update_fields=[
                "status",
                "availability_failures",
                "last_error",
                "uploaded_once",
            ]
        )

        if session.start_requested:
            return _start_uploaded_session(session)
        return session

    if remote_status == "Running":
        session.status = Session.STATUS_RUNNING
    elif remote_status == "Paused":
        session.status = Session.STATUS_PAUSED
    elif remote_status == "Done":
        session.status = Session.STATUS_DONE
    elif remote_status == "Error":
        session.status = Session.STATUS_FAILED
        session.last_error = response.get("reason", "Node reported an error")
        session.retry_allowed = True
    elif remote_status == "Aborted":
        if session.status == Session.STATUS_PAUSED:
            session.status = Session.STATUS_PAUSED
        elif not session.start_requested:
            session.status = Session.STATUS_UPLOADED
            session.save(
                update_fields=[
                    "status",
                    "availability_failures",
                    "last_error",
                    "uploaded_once",
                ]
            )
            return session
        else:
            session.status = Session.STATUS_INTERRUPTED
            session.checkpoint_warning = True
            session.save(
                update_fields=[
                    "status",
                    "availability_failures",
                    "last_error",
                    "checkpoint_warning",
                    "uploaded_once",
                ]
            )
            return _start_uploaded_session(session)
    else:
        session.status = Session.STATUS_FAILED
        session.last_error = "Unknown node session status: %s" % remote_status

    session.save(
        update_fields=[
            "status",
            "availability_failures",
            "last_error",
            "retry_allowed",
            "uploaded_once",
            "start_requested",
        ]
    )
    return session


def _node_api(session):
    if session.node is not None:
        return HashcatAPI(
            session.node.hostname,
            session.node.port,
            session.node.username,
            session.node.password,
        )

    if session.cleanup_hostname and session.cleanup_port:
        return HashcatAPI(
            session.cleanup_hostname,
            session.cleanup_port,
            session.cleanup_username,
            session.cleanup_password,
        )

    return None


def _remote_identity_matches(session):
    api = _node_api(session)
    if api is None:
        return None

    try:
        response = api.get_session_info(session.name)
    except (requests.exceptions.RequestException, OSError, ValueError, LookupError):
        return None

    if response is None:
        return None

    if _is_missing_session(response):
        return True

    if not isinstance(response, dict):
        return None

    if response.get("response") == "error":
        return None

    return not _configuration_conflict(session, response)


def _remove_remote_session(session):
    identity_matches = _remote_identity_matches(session)
    if identity_matches is not True:
        return False

    api = _node_api(session)
    if api is None:
        return False

    try:
        response = api.remove(session.name)
    except (requests.exceptions.RequestException, OSError, ValueError, LookupError):
        return False

    if response is None:
        return False

    if response.get("response") == "error":
        return _is_missing_session(response)

    return True


def cancel_session(session, reason="Cancelled by user"):
    with transaction.atomic():
        session = Session.objects.select_for_update().get(pk=session.pk)
        if session.status == Session.STATUS_DONE:
            return session

        if _remote_identity_matches(session) is False:
            session.status = Session.STATUS_FAILED
            session.start_requested = False
            session.cancel_pending = False
            session.retry_allowed = False
            session.last_error = "Session configuration conflict"
            session.save(
                update_fields=[
                    "status",
                    "start_requested",
                    "cancel_pending",
                    "retry_allowed",
                    "last_error",
                ]
            )
            return session

        session.status = Session.STATUS_CANCELLED
        session.start_requested = False
        if session.node is not None:
            session.cleanup_hostname = session.node.hostname
            session.cleanup_port = session.node.port
            session.cleanup_username = session.node.username
            session.cleanup_password = session.node.password
        session.cancel_pending = True
        session.last_error = "%s; cancellation pending" % reason
        session.save(
            update_fields=[
                "status",
                "start_requested",
                "cancel_pending",
                "last_error",
                "cleanup_hostname",
                "cleanup_port",
                "cleanup_username",
                "cleanup_password",
            ]
        )

    removed = _remove_remote_session(session)
    if removed:
        with transaction.atomic():
            session = Session.objects.select_for_update().get(pk=session.pk)
            if session.status == Session.STATUS_CANCELLED:
                session.cancel_pending = False
                session.last_error = reason
                session.cleanup_hostname = ""
                session.cleanup_port = None
                session.cleanup_username = ""
                session.cleanup_password = ""
                session.save(
                    update_fields=[
                        "cancel_pending",
                        "last_error",
                        "cleanup_hostname",
                        "cleanup_port",
                        "cleanup_username",
                        "cleanup_password",
                    ]
                )

    return Session.objects.get(pk=session.pk)


def reconcile_cancelled_session(session):
    if session.status != Session.STATUS_CANCELLED or not session.cancel_pending:
        return session

    if _remove_remote_session(session):
        session.cancel_pending = False
        session.last_error = session.last_error.replace("; cancellation pending", "")
        session.cleanup_hostname = ""
        session.cleanup_port = None
        session.cleanup_username = ""
        session.cleanup_password = ""
        session.save(
            update_fields=[
                "cancel_pending",
                "last_error",
                "cleanup_hostname",
                "cleanup_port",
                "cleanup_username",
                "cleanup_password",
            ]
        )

    return session


def retry_session(session):
    with transaction.atomic():
        session = Session.objects.select_for_update().get(pk=session.pk)
        return _retry_session_locked(session)


def _retry_session_locked(session):
    if session.status == Session.STATUS_INTERRUPTED and (
        session.expiry_pending or _is_expired(session)
    ):
        return _expire_session(session)

    if session.status == Session.STATUS_FAILED:
        if session.last_error == "Node session missing" or not session.retry_allowed:
            return session

        if session.uploaded_once:
            try:
                from Utils.hashcat import Hashcat
                Hashcat.update_potfile()
                current = _node_api(session).get_session_info(session.name)
            except (requests.exceptions.RequestException, OSError, ValueError, LookupError):
                return session

            if current is None:
                return session

            if _is_missing_session(current):
                _save_permanent_failure(
                    session,
                    "Node session missing",
                    retry_allowed=False,
                )
                return session

            if isinstance(current, dict) and current.get("response") != "error":
                if _configuration_conflict(session, current):
                    _save_permanent_failure(
                        session,
                        "Session configuration conflict",
                        retry_allowed=False,
                    )
                    return session

                remote_status = current.get("status")
                if remote_status in {"Running", "Paused", "Done"}:
                    session.status = {
                        "Running": Session.STATUS_RUNNING,
                        "Paused": Session.STATUS_PAUSED,
                        "Done": Session.STATUS_DONE,
                    }[remote_status]
                    session.last_error = ""
                    session.availability_failures = 0
                    session.retry_allowed = False
                    session.save(
                        update_fields=[
                            "status",
                            "last_error",
                            "availability_failures",
                            "retry_allowed",
                        ]
                    )
                    return session

                if remote_status in {"Not started", "Aborted"}:
                    session.status = Session.STATUS_UPLOADED
                    session.last_error = ""
                    session.availability_failures = 0
                    session.retry_allowed = False
                    session.save(
                        update_fields=[
                            "status",
                            "last_error",
                            "availability_failures",
                            "retry_allowed",
                        ]
                    )
                    if session.start_requested:
                        return _start_uploaded_session(session)
                    return session

            if not _remove_remote_session(session):
                return session

            session.uploaded_once = False
            session.potfile_line_retrieved = 0

        session.status = Session.STATUS_QUEUED
        session.last_error = ""
        session.availability_failures = 0
        session.retry_allowed = False
        session.save(
            update_fields=[
                "status",
                "last_error",
                "availability_failures",
                "retry_allowed",
                "uploaded_once",
                "potfile_line_retrieved",
            ]
        )

    if session.status == Session.STATUS_INTERRUPTED:
        return _start_uploaded_session(session)

    if session.status == Session.STATUS_QUEUED:
        return _dispatch_session(session)

    return session


def user_session_action(session, action):
    if action not in {"pause", "resume"}:
        return _user_session_action_unlocked(session, action)

    with transaction.atomic():
        session = Session.objects.select_for_update().get(pk=session.pk)
        return _user_session_action_unlocked(session, action)


def _user_session_action_unlocked(session, action):
    if action == "start":
        return request_start(session)
    if action in {"remove", "cancel", "quit"}:
        return cancel_session(session)
    if action == "retry":
        return retry_session(session)

    if action not in {"pause", "resume"}:
        return session
    if session.status in TERMINAL_STATUSES:
        return session

    identity_matches = _remote_identity_matches(session)
    if identity_matches is False:
        _save_permanent_failure(
            session,
            "Session configuration conflict",
            retry_allowed=False,
        )
        return session
    if identity_matches is None:
        _record_reconciliation_failure(
            session,
            "Node unavailable",
            count_for_interruption=False,
        )
        return session

    try:
        response = _node_api(session).action(session.name, action)
    except (requests.exceptions.RequestException, OSError, ValueError, LookupError) as exc:
        if _is_unavailable_error(exc):
            _record_reconciliation_failure(
                session,
                str(exc) or "Node unavailable",
                count_for_interruption=False,
            )
            return session

        _save_permanent_failure(session, str(exc))
        return session

    if response is None:
        _record_reconciliation_failure(
            session,
            "Node unavailable",
            count_for_interruption=False,
        )
        return session

    if response.get("response") == "error":
        missing = _is_missing_session(response)
        _save_permanent_failure(
            session,
            "Node session missing"
            if missing
            else response.get("message", "Node rejected action"),
            retry_allowed=not missing,
        )
        return session

    session.status = (
        Session.STATUS_PAUSED if action == "pause" else Session.STATUS_RUNNING
    )
    if response.get("checkpoint_warning"):
        session.checkpoint_warning = True
    session.last_error = ""
    session.availability_failures = 0
    session.save(
        update_fields=[
            "status",
            "last_error",
            "availability_failures",
            "checkpoint_warning",
        ]
    )
    return session


def create_session_job(
    *,
    hashfile,
    node,
    crack_type,
    rule,
    wordlist,
    mask,
    custom_words,
    device_type,
    brain_mode,
    end_timestamp,
    hashcat_debug_file,
):
    configuration_hash = _configuration_hash(
        hashfile,
        crack_type,
        rule,
        wordlist,
        mask,
        custom_words,
        device_type,
        brain_mode,
        end_timestamp,
        hashcat_debug_file,
    )
    session = Session.objects.create(
        name=_session_name(),
        hashfile=hashfile,
        hashfile_name=hashfile.name,
        owner=hashfile.owner,
        configuration_hash=configuration_hash,
        node=node,
        crack_type=crack_type,
        rule=rule,
        wordlist=wordlist,
        mask=mask,
        custom_words=json.dumps(custom_words),
        device_type=device_type,
        brain_mode=brain_mode,
        end_timestamp=end_timestamp,
        hashcat_debug_file=hashcat_debug_file,
    )

    return dispatch_session(session)
