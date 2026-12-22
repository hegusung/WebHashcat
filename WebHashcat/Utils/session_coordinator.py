import datetime
import json
import os
import random
import string

import requests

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


def _is_unavailable_error(exc):
    return isinstance(
        exc,
        (
            requests.exceptions.ConnectionError,
            requests.exceptions.Timeout,
        ),
    )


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
        )

    raise ValueError("Unsupported cracking type: %s" % session.crack_type)


def _start_uploaded_session(session):
    api = HashcatAPI(
        session.node.hostname,
        session.node.port,
        session.node.username,
        session.node.password,
    )

    try:
        response = api.action(session.name, "start")
    except (requests.exceptions.RequestException, OSError, ValueError, LookupError) as exc:
        if _is_unavailable_error(exc):
            _record_reconciliation_failure(session, str(exc) or "Node unavailable")
            return session

        _save_permanent_failure(session, str(exc))
        return session

    if response is None:
        _record_reconciliation_failure(session, "Node unavailable")
        return session

    if response.get("response") == "error":
        _save_permanent_failure(session, response.get("message", "Node rejected start"))
        return session

    session.status = Session.STATUS_RUNNING
    session.availability_failures = 0
    session.last_error = ""
    session.save(update_fields=["status", "availability_failures", "last_error"])
    return session


def dispatch_session(session):
    if session.status in TERMINAL_STATUSES:
        return session

    source_path = os.path.join(
        os.path.dirname(__file__),
        "..",
        "Files",
        "Hashfiles",
        session.hashfile.hashfile,
    )
    if session.status == Session.STATUS_QUEUED and not os.path.exists(source_path):
        session.status = Session.STATUS_CANCELLED
        session.start_requested = False
        session.last_error = "Source hashfile deleted"
        session.save(
            update_fields=["status", "start_requested", "last_error"]
        )
        return session

    if _is_expired(session):
        session.status = Session.STATUS_EXPIRED
        session.last_error = "Job deadline passed before dispatch"
        session.save(update_fields=["status", "last_error"])
        return session

    if session.status == Session.STATUS_UPLOADED:
        if session.start_requested:
            return _start_uploaded_session(session)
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
    session.save(
        update_fields=[
            "status",
            "availability_failures",
            "last_error",
            "retry_allowed",
        ]
    )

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


def _record_reconciliation_failure(session, message):
    session.availability_failures += 1
    session.last_error = message

    if (
        session.status == Session.STATUS_RUNNING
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
        "doesn't exist" in message
        or "doesnt exist" in message
        or "not found" in message
        or "inexistant" in message
    )


def reconcile_session(session):
    if session.status in TERMINAL_STATUSES:
        return session

    if _is_expired(session):
        if session.status in {Session.STATUS_RUNNING, Session.STATUS_PAUSED}:
            try:
                api = HashcatAPI(
                    session.node.hostname,
                    session.node.port,
                    session.node.username,
                    session.node.password,
                )
                api.action(session.name, "quit")
            except (requests.exceptions.RequestException, OSError):
                pass

        session.status = Session.STATUS_EXPIRED
        session.last_error = "Job deadline passed"
        session.save(update_fields=["status", "last_error"])
        return session

    api = HashcatAPI(
        session.node.hostname,
        session.node.port,
        session.node.username,
        session.node.password,
    )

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
            return dispatch_session(session)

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

    if (
        session.crack_type
        and response.get("crack_type")
        and response["crack_type"] != session.crack_type
    ):
        _save_permanent_failure(
            session,
            "Session configuration conflict",
            retry_allowed=False,
        )
        return session

    session.availability_failures = 0
    session.last_error = ""
    remote_status = response.get("status")

    if remote_status == "Not started":
        session.status = Session.STATUS_UPLOADED
        session.save(
            update_fields=[
                "status",
                "availability_failures",
                "last_error",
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
    elif remote_status == "Aborted":
        if session.status == Session.STATUS_PAUSED:
            session.status = Session.STATUS_PAUSED
        else:
            session.status = Session.STATUS_INTERRUPTED
            session.save(
                update_fields=[
                    "status",
                    "availability_failures",
                    "last_error",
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
        ]
    )
    return session


def _node_api(session):
    return HashcatAPI(
        session.node.hostname,
        session.node.port,
        session.node.username,
        session.node.password,
    )


def cancel_session(session, reason="Cancelled by user"):
    if session.status not in {Session.STATUS_CANCELLED, Session.STATUS_DONE}:
        try:
            if session.status != Session.STATUS_QUEUED:
                _node_api(session).remove(session.name)
        except (requests.exceptions.RequestException, OSError):
            pass

        session.status = Session.STATUS_CANCELLED
        session.start_requested = False
        session.last_error = reason
        session.save(update_fields=["status", "start_requested", "last_error"])

    return session


def retry_session(session):
    if session.status == Session.STATUS_FAILED:
        if session.last_error == "Node session missing" or not session.retry_allowed:
            return session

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
            ]
        )

    if session.status == Session.STATUS_QUEUED:
        return dispatch_session(session)

    return session


def user_session_action(session, action):
    if action == "start":
        return request_start(session)
    if action in {"remove", "cancel"}:
        return cancel_session(session)
    if action == "retry":
        return retry_session(session)

    if action not in {"pause", "resume"}:
        return session

    try:
        response = _node_api(session).action(session.name, action)
    except (requests.exceptions.RequestException, OSError, ValueError, LookupError) as exc:
        if _is_unavailable_error(exc):
            _record_reconciliation_failure(session, str(exc) or "Node unavailable")
            return session

        _save_permanent_failure(session, str(exc))
        return session

    if response is None:
        _record_reconciliation_failure(session, "Node unavailable")
        return session

    if response.get("response") == "error":
        _save_permanent_failure(session, response.get("message", "Node rejected action"))
        return session

    session.status = (
        Session.STATUS_PAUSED if action == "pause" else Session.STATUS_RUNNING
    )
    session.last_error = ""
    session.availability_failures = 0
    session.save(
        update_fields=[
            "status",
            "last_error",
            "availability_failures",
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
    session = Session.objects.create(
        name=_session_name(),
        hashfile=hashfile,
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
