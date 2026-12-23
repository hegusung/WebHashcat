import json
import csv
import random
import string
import os
import os.path
import tempfile
import humanize
import time
import traceback
import datetime
import requests
import base64
from collections import OrderedDict

from django.shortcuts import render
from django.shortcuts import redirect
from django.template import loader
from django.urls import reverse
from django.http import Http404
from django.http import HttpResponse
from django.contrib.auth.decorators import login_required
from django.middleware.csrf import get_token
from django.db.models import Q, Count, BinaryField
from django.db.models.functions import Cast
from django.db import connection
from django.contrib import messages
from django.db.models import Sum
from django.views.decorators.csrf import csrf_exempt
from django.utils.html import escape

from django.shortcuts import get_object_or_404

from operator import itemgetter

from django.contrib.auth.models import User
from Hashcat.models import Hashfile, Session, Hash, Search
from Nodes.models import Node
from Utils.models import Task

from Utils.hashcatAPI import HashcatAPI
from Utils.hashcat import Hashcat
from Utils.utils import del_hashfile_locks, Echo
from Utils.tasks import remove_hashfile_task
from Utils.utils import init_hashfile_locks
from Utils.tasks import import_hashfile_task, run_search_task
from Utils.session_coordinator import user_session_action


def _dashboard_session_buttons(session):
    buttons = []
    if session.status == Session.STATUS_UPLOADED and not session.start_requested:
        buttons.append(
            "<button title='Start session' type='button' class='btn btn-success btn-xs' "
            "onClick='session_action(\"%s\", \"start\")'>"
            "<span class='glyphicon glyphicon-play'></span></button>" % escape(session.name)
        )
    elif session.status == Session.STATUS_PAUSED:
        buttons.append(
            "<button title='Resume session' type='button' class='btn btn-success btn-xs' "
            "onClick='session_action(\"%s\", \"resume\")'>"
            "<span class='glyphicon glyphicon-play'></span></button>" % escape(session.name)
        )
    elif session.status == Session.STATUS_RUNNING:
        buttons.append(
            "<button title='Pause session' type='button' class='btn btn-warning btn-xs' "
            "onClick='session_action(\"%s\", \"pause\")'>"
            " <span class='glyphicon glyphicon-pause'></span></button>" % escape(session.name)
        )
    elif session.status == Session.STATUS_QUEUED and session.start_requested and session.availability_failures:
        buttons.append(
            "<button title='Retry now' type='button' class='btn btn-warning btn-xs' "
            "onClick='session_action(\"%s\", \"retry\")'>"
            "<span class='glyphicon glyphicon-repeat'></span></button>" % escape(session.name)
        )
    elif session.status == Session.STATUS_INTERRUPTED:
        buttons.append(
            "<button title='Retry session' type='button' class='btn btn-warning btn-xs' "
            "onClick='session_action(\"%s\", \"retry\")'>"
            "<span class='glyphicon glyphicon-repeat'></span></button>" % escape(session.name)
        )

    if session.status in {
        Session.STATUS_QUEUED,
        Session.STATUS_UPLOADED,
        Session.STATUS_PAUSED,
        Session.STATUS_RUNNING,
        Session.STATUS_INTERRUPTED,
    }:
        buttons.append(
            "<button title='Retry session' type='button' class='btn btn-warning btn-xs' "
            "onClick='session_action(\"%s\", \"retry\")'>"
            "<span class='glyphicon glyphicon-repeat'></span></button>" % escape(session.name)
        )
    elif session.status == Session.STATUS_FAILED and session.retry_allowed:
        buttons.append(
            "<button title='Retry now' type='button' class='btn btn-warning btn-xs' "
            "onClick='session_action(\"%s\", \"retry\")'>"
            "<span class='glyphicon glyphicon-repeat'></span></button>" % escape(session.name)
        )

    if session.status in {
        Session.STATUS_UPLOADED,
        Session.STATUS_PAUSED,
        Session.STATUS_RUNNING,
        Session.STATUS_INTERRUPTED,
    }:
        buttons.append(
            "<button title='Cancel session' type='button' class='btn btn-danger btn-xs' "
            "onClick='session_action(\"%s\", \"cancel\")'>"
            "<span class='glyphicon glyphicon-remove'></span></button>" % escape(session.name)
        )

    return "".join(buttons)


# Create your views here.

@login_required
def api_node_status(request):
    if request.method == "POST":
        params = request.POST
    else:
        params = request.GET

    result = {
        "draw": params["draw"],
    }

    node_object_list = Node.objects.all()

    data = []
    for node in node_object_list:
        try:
            hashcat_api = HashcatAPI(node.hostname, node.port, node.username, node.password)
            node_data = hashcat_api.get_hashcat_info()

            if node_data != None:
                nb_running = 0
                running = {}

                status = "Stopped"
                for session in node_data["sessions"]:
                    print(session)
                    if session["status"] == "Running":
                        nb_running += 1
                        status = "Running"

                        session = Session.objects.filter(name=session["name"]).first()

                        if session != None:
                            owner = session.owner
                            username = owner.username if owner is not None else "unknown"
                            if username not in running:
                                running[username] = 0
                            running[username] += 1
                        else:
                            if not "unknown" in running:
                                running["unknown"] = 0
                            running["unknown"] += 1

                running_text = []
                for username, nb in running.items():
                    running_text.append("%s: %d" % (username, nb))

                data.append([
                    escape(node.name),
                    node_data["version"],
                    status,
                    "<br/>".join(running_text)
                ])
            else:
                data.append([
                    escape(node.name),
                    "",
                    "Disconnected",
                    ""
                ])
        except ConnectionRefusedError:
            data.append([
                escape(node.name),
                "",
                "Error",
                ""
            ])
        except requests.exceptions.ConnectionError:
            data.append([
                escape(node.name),
                "",
                "Error",
                ""
            ])

    result["data"] = data

    for query in connection.queries[-1:]:
        print(query["sql"])
        print(query["time"])

    return HttpResponse(json.dumps(result), content_type="application/json")

@login_required
def api_statistics(request):
    if request.method == "POST":
        params = request.POST
    else:
        params = request.GET

    result = {
        "draw": params["draw"],
    }

    data = []

    if request.user.is_staff:
        count_lines = Hashfile.objects.aggregate(Sum('line_count'))["line_count__sum"]
        count_cracked = Hashfile.objects.aggregate(Sum('cracked_count'))["cracked_count__sum"]
    else:
        count_lines = Hashfile.objects.filter(owner=request.user).aggregate(Sum('line_count'))["line_count__sum"]
        count_cracked = Hashfile.objects.filter(owner=request.user).aggregate(Sum('cracked_count'))["cracked_count__sum"]

    if count_cracked == None:
        count_cracked = 0
    if count_lines == None:
        data.append(["<b>Lines</b>", humanize.intcomma(0)])
        data.append(["<b>Cracked</b>", "%s (%.2f%%)" % (humanize.intcomma(count_cracked), 0)])
    else:
        data.append(["<b>Lines</b>", humanize.intcomma(count_lines)])
        data.append(["<b>Cracked</b>", "%s (%.2f%%)" % (humanize.intcomma(count_cracked), count_cracked/count_lines*100.0 if count_lines != 0 else 0.0)])
    data.append(["<b>Hashfiles</b>", Hashfile.objects.count()])
    data.append(["<b>Nodes</b>", Node.objects.count()])

    result["data"] = data

    return HttpResponse(json.dumps(result), content_type="application/json")

@login_required
def api_cracked_ratio(request):
    if request.method == "POST":
        params = request.POST
    else:
        params = request.GET

    if request.user.is_staff:
        count_lines = Hashfile.objects.aggregate(Sum('line_count'))["line_count__sum"]
        count_cracked = Hashfile.objects.aggregate(Sum('cracked_count'))["cracked_count__sum"]
    else:
        count_lines = Hashfile.objects.filter(owner=request.user).aggregate(Sum('line_count'))["line_count__sum"]
        count_cracked = Hashfile.objects.filter(owner=request.user).aggregate(Sum('cracked_count'))["cracked_count__sum"]

    if count_cracked == None:
        count_cracked = 0
    if count_lines == None:
        result = [
            ["Cracked", 0.0],
            ["Uncracked", 0.0],
        ]
    else:
        result = [
            ["Cracked", count_cracked/count_lines*100.0 if count_lines != 0 else 0.0],
            ["Uncracked", (1-count_cracked/count_lines)*100.0 if count_lines != 0 else 0.0],
        ]

    return HttpResponse(json.dumps(result), content_type="application/json")


@login_required
def api_running_sessions(request):
    if request.method == "POST":
        params = request.POST
    else:
        params = request.GET

    result = {
        "draw": params["draw"],
    }

    data = []
    if request.user.is_staff:
        session_list = Session.objects.all()
    else:
        session_list = Session.objects.filter(owner=request.user)

    for session in session_list:
        if session.status in {
            Session.STATUS_QUEUED,
            Session.STATUS_FAILED,
            Session.STATUS_CANCELLED,
            Session.STATUS_EXPIRED,
            Session.STATUS_DONE,
        } and not (
            session.status == Session.STATUS_QUEUED and session.start_requested
        ):
            continue

        node = session.node
        if node is None:
            continue

        if session.status in {
            Session.STATUS_QUEUED,
            Session.STATUS_UPLOADED,
            Session.STATUS_PAUSED,
            Session.STATUS_INTERRUPTED,
        }:
            data.append({
                "hashfile": escape(session.hashfile.name if session.hashfile else session.hashfile_name),
                "node": escape(node.name),
                "type": escape(session.crack_type or ""),
                "rule_mask": escape(session.rule or session.mask or ""),
                "wordlist": escape(session.wordlist or ""),
                "remaining": (
                    "Start requested (waiting for node)"
                    if session.status in {
                        Session.STATUS_QUEUED,
                        Session.STATUS_UPLOADED,
                    } and session.start_requested
                    else escape(session.status)
                ),
                "progress": "",
                "speed": "",
                "buttons": _dashboard_session_buttons(session),
            })
            continue

        try:
            hashcat_api = HashcatAPI(node.hostname, node.port, node.username, node.password)
            session_info = hashcat_api.get_session_info(session.name)

            if session_info == None:
                data.append({
                    "hashfile": escape(session.hashfile.name if session.hashfile else session.hashfile_name),
                    "node": escape(node.name),
                    "type": "",
                    "rule_mask": "",
                    "wordlist": "",
                    "remaining": (
                        "Start requested (waiting for node)"
                        if session.status == Session.STATUS_UPLOADED and session.start_requested
                        else "Node unavailable"
                    ),
                    "progress": "",
                    "speed": "",
                    "buttons": _dashboard_session_buttons(session),
                })

            elif session_info['response'] != 'error' and session_info["status"] == "Running":
                if session_info["crack_type"] == "dictionary":
                    rule_mask = session_info["rule"]
                    wordlist = session_info["wordlist"]
                elif session_info["crack_type"] == "mask":
                    rule_mask = session_info["mask"]
                    wordlist = ""

                data.append({
                    "hashfile": escape(session.hashfile.name if session.hashfile else session.hashfile_name),
                    "node": escape(node.name),
                    "type": escape(session_info["crack_type"]),
                    "rule_mask": escape(rule_mask),
                    "wordlist": escape(wordlist),
                    "remaining": session_info["time_estimated"],
                    "progress": "%s %%" % session_info["progress"],
                    "speed": session_info["speed"].split('@')[0].strip(),
                    "buttons": _dashboard_session_buttons(session),
                })
        except ConnectionRefusedError:
            pass

    result["data"] = data

    return HttpResponse(json.dumps(result), content_type="application/json")

@login_required
def api_error_sessions(request):
    if request.method == "POST":
        params = request.POST
    else:
        params = request.GET

    result = {
        "draw": params["draw"],
    }

    data = []
    if request.user.is_staff:
        session_list = Session.objects.all()
    else:
        session_list = Session.objects.filter(owner=request.user)

    for session in session_list:
        if session.status == Session.STATUS_QUEUED:
            continue

        if session.status in {
            Session.STATUS_FAILED,
            Session.STATUS_CANCELLED,
            Session.STATUS_EXPIRED,
        }:
            data.append({
                "hashfile": escape(session.hashfile.name if session.hashfile else session.hashfile_name),
                "node": escape(session.node.name) if session.node else "Deleted node",
                "type": escape(session.crack_type or ""),
                "rule_mask": escape(session.rule or session.mask or ""),
                "wordlist": escape(session.wordlist or ""),
                "remaining": escape(session.status),
                "progress": "",
                "speed": escape(session.last_error or ""),
                "status": escape(session.status),
                "reason": escape(session.last_error or ""),
                "buttons": _dashboard_session_buttons(session),
            })
            continue

        node = session.node
        if node is None:
            continue

        try:
            hashcat_api = HashcatAPI(node.hostname, node.port, node.username, node.password)
            session_info = hashcat_api.get_session_info(session.name)

            if session_info == None:
                data.append({
                    "hashfile": escape(session.hashfile.name if session.hashfile else session.hashfile_name),
                    "node": escape(node.name),
                    "type": "",
                    "rule_mask": "",
                    "wordlist": "",
                    "status": "Disconnected from node",
                    "reason": "",
                    "buttons": "",
                })
            elif session_info['response'] != 'error' and not session_info["status"] in ["Not started", "Running", "Paused", "Done"]:
                if session_info["crack_type"] == "dictionary":
                    rule_mask = session_info["rule"]
                    wordlist = session_info["wordlist"]
                elif session_info["crack_type"] == "mask":
                    rule_mask = session_info["mask"]
                    wordlist = ""

                data.append({
                    "hashfile": escape(session.hashfile.name if session.hashfile else session.hashfile_name),
                    "node": escape(node.name),
                    "type": escape(session_info["crack_type"]),
                    "rule_mask": escape(rule_mask),
                    "wordlist": escape(wordlist),
                    "status": escape(session_info["status"]),
                    "reason": escape(session_info["reason"]),
                    "buttons": "",
                })
            elif session_info['response'] == 'error':
                data.append({
                    "hashfile": escape(session.hashfile.name if session.hashfile else session.hashfile_name),
                    "node": escape(node.name),
                    "type": "",
                    "rule_mask": "",
                    "wordlist": "",
                    "status": "Inexistant session on node",
                    "reason": "",
                    "buttons": "",
                })

        except ConnectionRefusedError:
            pass

    result["data"] = data

    return HttpResponse(json.dumps(result), content_type="application/json")



@login_required
def api_hashfiles(request):
    if request.method == "POST":
        params = request.POST
    else:
        params = request.GET

    result = {
        "draw": params["draw"],
    }

    session_status = {}
    unavailable_nodes = set()

    node_object_list = Node.objects.all()
    for node in node_object_list:
        try:
            hashcat_api = HashcatAPI(node.hostname, node.port, node.username, node.password)
            hashcat_info = hashcat_api.get_hashcat_info()
            if hashcat_info != None:
                for session in hashcat_info["sessions"]:
                    session_status[session["name"]] = session["status"]
            else:
                unavailable_nodes.add(node.id)
        except requests.exceptions.ConnectionError:
            unavailable_nodes.add(node.id)
        except ConnectionRefusedError:
            unavailable_nodes.add(node.id)
        except requests.exceptions.ConnectTimeout:
            unavailable_nodes.add(node.id)


    if request.user.is_staff:
        hashfile_list = Hashfile.objects
    else:
        hashfile_list = Hashfile.objects.filter(owner=request.user)


    sort_index = ["name", "name", "hash_type", "line_count", "cracked_count", "name", "name", "name"][int(params["order[0][column]"])]
    sort_index = "-" + sort_index if params["order[0][dir]"] == "desc" else sort_index
    hashfile_list = hashfile_list.filter(name__contains=params["search[value]"]).order_by(sort_index)[int(params["start"]):int(params["start"])+int(params["length"])]

    data = []
    for hashfile in hashfile_list:
            buttons = "<a href='%s'><button title='Export cracked results' class='btn btn-info btn-xs' ><span class='glyphicon glyphicon-download-alt'></span></button></a>" % reverse('Hashcat:export_cracked', args=(hashfile.id,))
            buttons += "<button title='Create new cracking session' style='margin-left: 5px' class='btn btn-primary btn-xs' data-toggle='modal' data-target='#action_new' data-hashfile='%s' data-hashfile_id=%d ><span class='glyphicon glyphicon-plus'></span></button>" % (escape(hashfile.name), hashfile.id)
            buttons += "<button title='Remove hashfile' style='margin-left: 5px' type='button' class='btn btn-danger btn-xs' onClick='hashfile_action(%d, \"%s\")'><span class='glyphicon glyphicon-remove'></span></button>" % (hashfile.id, "remove")

            buttons = "<div style='float: right'>%s</div>" % buttons

            running_session_count = 0
            total_session_count =  Session.objects.filter(hashfile_id=hashfile.id).count()
            for session in Session.objects.filter(hashfile_id=hashfile.id):
                if session.node_id in unavailable_nodes:
                    continue
                if session_status.get(session.name, session.status) == Session.STATUS_RUNNING:
                    running_session_count += 1

            item = {
                "DT_RowId": "row_%d" % hashfile.id,
                "name": "<a href='%s'>%s<a/>" % (reverse('Hashcat:hashfile', args=(hashfile.id,)), escape(hashfile.name)),
                "type": "Plaintext" if hashfile.hash_type == -1 else escape(Hashcat.get_hash_types()[hashfile.hash_type]["name"]),
                "line_count": humanize.intcomma(hashfile.line_count),
                "cracked": "%s (%.2f%%)" % (humanize.intcomma(hashfile.cracked_count), hashfile.cracked_count/hashfile.line_count*100) if hashfile.line_count > 0 else "0",
                "username_included": "yes" if hashfile.username_included else "no",
                "sessions_count": "%d / %d" % (running_session_count, total_session_count),
                "buttons": buttons,
            }

            if request.user.is_staff:
                item['created_by'] = hashfile.owner.username

            data.append(item)

    result["data"] = data


    if request.user.is_staff:
        result["recordsTotal"] = Hashfile.objects.all().count()
        result["recordsFiltered"] = Hashfile.objects.filter(name__contains=params["search[value]"]).count()
    else:
        result["recordsTotal"] = Hashfile.objects.filter(owner=request.user).count()
        result["recordsFiltered"] = Hashfile.objects.filter(owner=request.user).filter(name__contains=params["search[value]"]).count()

    for query in connection.queries[-4:]:
        print(query["sql"])
        print(query["time"])

    return HttpResponse(json.dumps(result), content_type="application/json")

@login_required
def api_hashfile_sessions(request):
    if request.method == "POST":
        params = request.POST
    else:
        params = request.GET

    result = {
        "draw": params["draw"],
    }

    hashfile_id = int(params["hashfile_id"][4:] if params["hashfile_id"].startswith("row_") else params["hashfile_id"])

    data = []
    for session in Session.objects.filter(hashfile_id=hashfile_id):
        node = session.node
        hashfile = session.hashfile

        if hashfile.owner != request.user and not request.user.is_staff:
            continue

        if node is None:
            data.append({
                "node": "Deleted node",
                "type": escape(session.crack_type or ""),
                "rule_mask": escape(session.rule or session.mask or ""),
                "wordlist": escape(session.wordlist or ""),
                "status": escape(session.status),
                "remaining": "",
                "progress": "",
                "speed": "",
                "buttons": "",
            })
            continue

        if session.status in {
            Session.STATUS_QUEUED,
            Session.STATUS_INTERRUPTED,
            Session.STATUS_FAILED,
            Session.STATUS_CANCELLED,
            Session.STATUS_EXPIRED,
            Session.STATUS_DONE,
        }:
            buttons = ""
            if session.status in {Session.STATUS_QUEUED, Session.STATUS_INTERRUPTED}:
                if not (
                    session.status == Session.STATUS_QUEUED
                    and session.start_requested
                ):
                    buttons += "<button title='Start session' type='button' class='btn btn-success btn-xs' onClick='session_action(\"%s\", \"start\")'><span class='glyphicon glyphicon-play'></span></button>" % escape(session.name)
                if session.status == Session.STATUS_INTERRUPTED or (
                    session.status == Session.STATUS_QUEUED and session.availability_failures
                ):
                    buttons += "<button title='Retry now' style='margin-left: 5px' type='button' class='btn btn-warning btn-xs' onClick='session_action(\"%s\", \"retry\")'><span class='glyphicon glyphicon-repeat'></span></button>" % escape(session.name)
                buttons += "<button title='Cancel session' style='margin-left: 5px' type='button' class='btn btn-danger btn-xs' onClick='session_action(\"%s\", \"cancel\")'><span class='glyphicon glyphicon-remove'></span></button>" % escape(session.name)
            elif session.status == Session.STATUS_FAILED and session.retry_allowed:
                buttons = "<button title='Retry session' type='button' class='btn btn-warning btn-xs' onClick='session_action(\"%s\", \"retry\")'><span class='glyphicon glyphicon-repeat'></span></button>" % escape(session.name)

            status = (
                "Start requested (waiting for node)"
                if session.status == Session.STATUS_QUEUED and session.start_requested
                else escape(session.status)
            )
            if session.status == Session.STATUS_INTERRUPTED or session.checkpoint_warning:
                status += " <a href='#' data-toggle='tooltip' data-placement='right' title='Recovery resumes from the last checkpoint; work since that checkpoint may repeat'><span class='glyphicon glyphicon-info-sign' aria-hidden='true'></span></a>"
            elif session.last_error:
                status += " <a href='#' data-toggle='tooltip' data-placement='right' title='%s'><span class='glyphicon glyphicon-info-sign' aria-hidden='true'></span></a>" % escape(session.last_error)

            data.append({
                "node": escape(node.name),
                "type": escape(session.crack_type or ""),
                "rule_mask": escape(session.rule or session.mask or ""),
                "wordlist": escape(session.wordlist or ""),
                "status": status,
                "remaining": "",
                "progress": "",
                "speed": "",
                "buttons": "<div style='float: right'>%s</div>" % buttons,
            })
            continue

        try:
            hashcat_api = HashcatAPI(node.hostname, node.port, node.username, node.password)
            session_info = hashcat_api.get_session_info(session.name)
            
            if session_info == None:
                status = (
                    "Start requested (waiting for node)"
                    if session.status == Session.STATUS_UPLOADED and session.start_requested
                    else "Node unavailable"
                )
                crack_type = escape(session.crack_type or "")
                rule_mask = escape(session.rule or session.mask or "")
                wordlist = escape(session.wordlist or "")
                remaining = ""
                progress = ""
                speed = ""
                buttons =  "<button title='Cancel session' style='margin-left: 5px' type='button' class='btn btn-danger btn-xs' onClick='session_action(\"%s\", \"cancel\")'><span class='glyphicon glyphicon-remove'></span></button>" % escape(session.name)
                if session.status == Session.STATUS_INTERRUPTED or (
                    session.status == Session.STATUS_UPLOADED and not session.start_requested
                ):
                    buttons = "<button title='Start session' type='button' class='btn btn-success btn-xs' onClick='session_action(\"%s\", \"start\")'><span class='glyphicon glyphicon-play'></span></button>%s" % (escape(session.name), buttons)
            elif session_info["response"] != "error":
                if session_info["status"] == "Not started":
                    if session.start_requested:
                        buttons = "<button title='Cancel session' type='button' class='btn btn-danger btn-xs' onClick='session_action(\"%s\", \"cancel\")'><span class='glyphicon glyphicon-remove'></span></button>" % escape(session.name)
                    else:
                        buttons =  "<button title='Start session' type='button' class='btn btn-success btn-xs' onClick='session_action(\"%s\", \"%s\")'><span class='glyphicon glyphicon-play'></span></button>" % (escape(session.name), "start")
                        buttons +=  "<button title='Remove session' style='margin-left: 5px' type='button' class='btn btn-danger btn-xs' onClick='session_action(\"%s\", \"%s\")'><span class='glyphicon glyphicon-remove'></span></button>" % (escape(session.name), "remove")
                elif session_info["status"] == "Running":
                    buttons =  "<button title='Pause session' type='button' class='btn btn-warning btn-xs' onClick='session_action(\"%s\", \"%s\")'><span class='glyphicon glyphicon-pause'></span></button>" % (escape(session.name), "pause")
                    buttons +=  "<button title='Stop session' style='margin-left: 5px' type='button' class='btn btn-danger btn-xs' onClick='session_action(\"%s\", \"%s\")'><span class='glyphicon glyphicon-stop'></span></button>" % (escape(session.name), "quit")
                elif session_info["status"] == "Paused":
                    buttons =  "<button title='Resume session' type='button' class='btn btn-success btn-xs' onClick='session_action(\"%s\", \"%s\")'><span class='glyphicon glyphicon-play'></span></button>" % (escape(session.name), "resume")
                    buttons +=  "<button title='Stop session' style='margin-left: 5px' type='button' class='btn btn-danger btn-xs' onClick='session_action(\"%s\", \"%s\")'><span class='glyphicon glyphicon-stop'></span></button>" % (escape(session.name), "quit")
                elif session_info["status"] == "Done":
                    buttons = ""
                else:
                    buttons =  "<button title='Start session' type='button' class='btn btn-success btn-xs' onClick='session_action(\"%s\", \"%s\")'><span class='glyphicon glyphicon-play'></span></button>" % (escape(session.name), "start")
                    buttons +=  "<button title='Remove session' style='margin-left: 5px' type='button' class='btn btn-danger btn-xs' onClick='session_action(\"%s\", \"%s\")'><span class='glyphicon glyphicon-remove'></span></button>" % (escape(session.name), "remove")

                buttons = "<div style='float: right'>%s</div>" % buttons

                if session_info["crack_type"] == "dictionary":
                    rule_mask = session_info["rule"]
                    wordlist = session_info["wordlist"]
                elif session_info["crack_type"] == "mask":
                    rule_mask = session_info["mask"]
                    wordlist = ""

                status = (
                    "Start requested (waiting for node)"
                    if session_info["status"] == "Not started" and session.start_requested
                    else "Uploaded" if session_info["status"] == "Not started"
                    else session_info["status"]
                )
                if session.checkpoint_warning:
                    status += " <a href='#' data-toggle='tooltip' data-placement='right' title='Recovery resumes from the last checkpoint; work since that checkpoint may repeat'><span class='glyphicon glyphicon-info-sign' aria-hidden='true'></span></a>"
                elif status == "Error":
                    status += ' <a href="#" data-toggle="tooltip" data-placement="right" title="%s"><span class="glyphicon glyphicon-info-sign" aria-hidden="true"></span></a>' % escape(session_info["reason"])

                crack_type = escape(session_info["crack_type"])
                remaining = escape(session_info["time_estimated"])
                progress = escape("%s %%" % session_info["progress"])
                speed = escape(session_info["speed"])
            else:
                status = "Inexistant"
                crack_type = ""
                rule_mask = ""
                wordlist = ""
                remaining = ""
                progress = ""
                speed = ""
                buttons =  "<button title='Remove session' style='margin-left: 5px' type='button' class='btn btn-danger btn-xs' onClick='session_action(\"%s\", \"%s\")'><span class='glyphicon glyphicon-remove'></span></button>" % (escape(session.name), "remove")

            data.append({
                "node": escape(node.name),
                "type": crack_type,
                "rule_mask": rule_mask,
                "wordlist": wordlist,
                "status": status,
                "remaining": remaining,
                "progress": progress,
                "speed": speed,
                "buttons": buttons,
            })
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout, ConnectionRefusedError):
            buttons = "<button title='Cancel session' type='button' class='btn btn-danger btn-xs' onClick='session_action(\"%s\", \"cancel\")'><span class='glyphicon glyphicon-remove'></span></button>" % escape(session.name)
            if session.status in {Session.STATUS_QUEUED, Session.STATUS_UPLOADED, Session.STATUS_INTERRUPTED}:
                buttons = "<button title='Start session' type='button' class='btn btn-success btn-xs' onClick='session_action(\"%s\", \"start\")'><span class='glyphicon glyphicon-play'></span></button>%s" % (escape(session.name), buttons)

            data.append({
                "node": escape(node.name),
                "type": "",
                "rule_mask": "",
                "wordlist": "",
                "status": "Node unavailable",
                "remaining": "",
                "progress": "",
                "speed": "",
                "buttons": "<div style='float: right'>%s</div>" % buttons,
            })

    result["data"] = data

    for query in connection.queries[-1:]:
        print(query["sql"])
        print(query["time"])

    return HttpResponse(json.dumps(result), content_type="application/json")

@login_required
def api_hashfile_cracked(request, hashfile_id):
    if request.method == "POST":
        params = request.POST
    else:
        params = request.GET

    hashfile = get_object_or_404(Hashfile, id=hashfile_id)

    if hashfile.owner != request.user and not request.user.is_staff:
        raise Http404("You do not have permission to view this object.")

    result = {
        "draw": params["draw"],
    }

    if hashfile.username_included:
        sort_index = ["username", "password"][int(params["order[0][column]"])]
        sort_index = "-" + sort_index if params["order[0][dir]"] == "desc" else sort_index
    else:
        sort_index = ["hash", "password"][int(params["order[0][column]"])]
        sort_index = "-" + sort_index if params["order[0][dir]"] == "desc" else sort_index

    total_count = Hash.objects.filter(password__isnull=False, hashfile_id=hashfile.id).count()

    if len(params["search[value]"]) == 0:
        if hashfile.username_included:
            cracked_list = Hash.objects.filter(password__isnull=False, hashfile_id=hashfile.id).order_by(sort_index)[int(params["start"]):int(params["start"])+int(params["length"])]
            filtered_count = total_count
        else:
            cracked_list = Hash.objects.filter(password__isnull=False, hashfile_id=hashfile.id).order_by(sort_index)[int(params["start"]):int(params["start"])+int(params["length"])]
            filtered_count = total_count
    else:
        if hashfile.username_included:
            cracked_list = Hash.objects.filter(Q(username__contains=params["search[value]"]) | Q(password__contains=params["search[value]"]), password__isnull=False, hashfile_id=hashfile.id).order_by(sort_index)[int(params["start"]):int(params["start"])+int(params["length"])]
            filtered_count = Hash.objects.filter(Q(username__contains=params["search[value]"]) | Q(password__contains=params["search[value]"]), password__isnull=False, hashfile_id=hashfile.id).count()
        else:
            cracked_list = Hash.objects.filter(Q(hash__contains=params["search[value]"]) | Q(password__contains=params["search[value]"]), password__isnull=False, hashfile_id=hashfile.id).order_by(sort_index)[int(params["start"]):int(params["start"])+int(params["length"])]
            filtered_count = Hash.objects.filter(Q(hash__contains=params["search[value]"]) | Q(password__contains=params["search[value]"]), password__isnull=False, hashfile_id=hashfile.id).count()

    data = []
    for cracked in cracked_list:
        if hashfile.username_included:
            data.append([escape(cracked.username), escape(cracked.password)])
        else:
            data.append([escape(cracked.hash), escape(cracked.password)])

    for query in connection.queries[-3:]:
        print(query["sql"])
        print(query["time"])

    result["data"] = data
    result["recordsTotal"] = total_count
    result["recordsFiltered"] = filtered_count

    return HttpResponse(json.dumps(result), content_type="application/json")

@login_required
def api_hashfile_top_password(request, hashfile_id, N):
    if request.method == "POST":
        params = request.POST
    else:
        params = request.GET

    hashfile = get_object_or_404(Hashfile, id=hashfile_id)

    if hashfile.owner != request.user and not request.user.is_staff:
        raise Http404("You do not have permission to view this object.")

    pass_count_list = Hash.objects.raw("SELECT 1 AS id, MAX(password) AS password, COUNT(*) AS count FROM Hashcat_hash WHERE hashfile_id=%s AND password IS NOT NULL GROUP BY BINARY password ORDER BY count DESC LIMIT 10", [hashfile.id])

    top_password_list = []
    count_list = []
    for item in pass_count_list:
        top_password_list.append(escape(item.password))
        count_list.append(item.count)

    res = {
        "top_password_list": top_password_list,
        "count_list": count_list,
    }

    for query in connection.queries[-1:]:
        print(query["sql"])
        print(query["time"])

    return HttpResponse(json.dumps(res), content_type="application/json")

@login_required
def api_hashfile_top_password_len(request, hashfile_id, N):
    if request.method == "POST":
        params = request.POST
    else:
        params = request.GET

    hashfile = get_object_or_404(Hashfile, id=hashfile_id)

    if hashfile.owner != request.user and not request.user.is_staff:
        raise Http404("You do not have permission to view this object.")

    # didn't found the correct way in pure django...
    pass_count_list = Hash.objects.raw("SELECT 1 AS id, MAX(password_len) AS password_len, COUNT(*) AS count FROM Hashcat_hash WHERE hashfile_id=%s AND password IS NOT NULL GROUP BY password_len", [hashfile.id])

    min_len = None
    max_len = None
    len_count = {}
    for item in pass_count_list:
        if min_len == None:
            min_len = item.password_len
        else:
            min_len = min(min_len, item.password_len)
        if max_len == None:
            max_len = item.password_len
        else:
            max_len = min(max_len, item.password_len)
        len_count[item.password_len] = item.count

    if min_len != None and max_len != None:
        for length in range(min_len, max_len+1):
            if not length in len_count:
                len_count[length] = 0

    len_count = OrderedDict(sorted(len_count.items()))

    res = {
        "password_length_list": list(len_count.keys()),
        "count_list": list(len_count.values()),
    }

    for query in connection.queries[-1:]:
        print(query["sql"])
        print(query["time"])

    return HttpResponse(json.dumps(res), content_type="application/json")

@login_required
def api_hashfile_top_password_charset(request, hashfile_id, N):
    if request.method == "POST":
        params = request.POST
    else:
        params = request.GET

    hashfile = get_object_or_404(Hashfile, id=hashfile_id)

    if hashfile.owner != request.user and not request.user.is_staff:
        raise Http404("You do not have permission to view this object.")

    # didn't found the correct way in pure django...
    pass_count_list = Hash.objects.raw("SELECT 1 AS id, MAX(password_charset) AS password_charset, COUNT(*) AS count FROM Hashcat_hash WHERE hashfile_id=%s AND password IS NOT NULL GROUP BY password_charset ORDER BY count DESC LIMIT 10", [hashfile.id])

    password_charset_list = []
    count_list = []
    for item in pass_count_list:
        password_charset_list.append(escape(item.password_charset))
        count_list.append(item.count)

    res = {
        "password_charset_list": password_charset_list,
        "count_list": count_list,
    }

    for query in connection.queries[-1:]:
        print(query["sql"])
        print(query["time"])

    return HttpResponse(json.dumps(res), content_type="application/json")

@login_required
def api_session_action(request):
    if request.method == "POST":
        params = request.POST
    else:
        params = request.GET

    session = get_object_or_404(Session, name=params["session_name"])
    owner = session.owner or (session.hashfile.owner if session.hashfile else None)

    if owner != request.user and not request.user.is_staff:
        raise Http404("You do not have permission to view this object.")

    session = user_session_action(session, params["action"])
    return HttpResponse(
        json.dumps(
            {
                "response": "ok",
                "status": session.status,
                "message": session.last_error,
            }
        ),
        content_type="application/json",
    )

@login_required
def api_hashfile_action(request):
    if request.method == "POST":
        params = request.POST
    else:
        params = request.GET

    hashfile = get_object_or_404(Hashfile, id=params["hashfile_id"])

    if hashfile.owner != request.user and not request.user.is_staff:
        raise Http404("You do not have permission to view this object.")

    print("Hashfile %s action %s" % (hashfile.name, params["action"])) 

    if params["action"] == "remove":
        remove_hashfile_task.delay(hashfile.id)

    return HttpResponse(json.dumps({"result": "success"}), content_type="application/json")

def api_get_messages(request):
    if request.method == "POST":
        params = request.POST
    else:
        params = request.GET

    message_list = []
    for task in Task.objects.all():
        message_list.append({"message": task.message})

    return HttpResponse(json.dumps({"result": "success", "messages": message_list}), content_type="application/json")

@login_required
def api_search_list(request):
    if request.method == "POST":
        params = request.POST
    else:
        params = request.GET

    result = {
        "draw": params["draw"],
    }

    if request.user.is_staff:
        search_list = Search.objects
    else:
        search_list = Search.objects.filter(owner=request.user)


    sort_index = ["name", "status", "output_lines"][int(params["order[0][column]"])]
    sort_index = "-" + sort_index if params["order[0][dir]"] == "desc" else sort_index
    search_list = search_list.filter(name__contains=params["search[value]"]).order_by(sort_index)[int(params["start"]):int(params["start"])+int(params["length"])]

    data = []
    for search in search_list:
        buttons = ""
        if os.path.exists(search.output_file):
            buttons = "<a href='%s'><button title='Export search results' class='btn btn-info btn-xs' ><span class='glyphicon glyphicon-download-alt'></span></button></a>" % reverse('Hashcat:export_search', args=(search.id,))
        if search.status in ["Done", "Aborted", "Error"]:
            buttons += "<button title='Restart search' style='margin-left: 5px' type='button' class='btn btn-primary btn-xs' onClick='search_action(%d, \"%s\")'><span class='glyphicon glyphicon-refresh'></span></button>" % (search.id, "reload")
            buttons += "<button title='Remove search' style='margin-left: 5px' type='button' class='btn btn-danger btn-xs' onClick='search_action(%d, \"%s\")'><span class='glyphicon glyphicon-remove'></span></button>" % (search.id, "remove")

        buttons = "<div style='float: right'>%s</div>" % buttons

        data.append([
            escape(search.name),
            search.status,
            humanize.intcomma(search.output_lines) if search.output_lines != None else "",
            str(datetime.timedelta(seconds=search.processing_time)) if search.processing_time != None else "",
            buttons,
        ])

    result["data"] = data
    result["recordsTotal"] = Search.objects.all().count()
    result["recordsFiltered"] = Search.objects.filter(name__contains=params["search[value]"]).count()

    return HttpResponse(json.dumps(result), content_type="application/json")

@login_required
def api_search_action(request):
    if request.method == "POST":
        params = request.POST
    else:
        params = request.GET

    search = get_object_or_404(Search, id=params["search_id"])

    if search.owner != request.user and not request.user.is_staff:
        raise Http404("You do not have permission to view this object.")

    if params["action"] == "remove":
        if os.path.exists(search.output_file):
            os.remove(search.output_file)
        search.delete()
    elif params["action"] == "reload":
        run_search_task.delay(search.id)

    return HttpResponse(json.dumps({"result": "success"}), content_type="application/json")

@csrf_exempt
def api_upload_file(request):
    auth_header = request.META.get('HTTP_AUTHORIZATION', '')
    token_type, _, credentials = auth_header.partition(' ')

    username, password = base64.b64decode(credentials).decode().split(':')

    try:
        user = User.objects.get(username=username)
    except User.DoesNotExist:
        return HttpResponse(status=401)

    if not user.is_staff:
        return HttpResponse(status=401)
    
    password_valid = user.check_password(password)
    if token_type != 'Basic' or not password_valid:
        return HttpResponse(status=401)

    if request.method == "POST":
        params = request.POST
    else:
        return HttpResponse(json.dumps({"result": "error", "value": "Only POST accepted"}), content_type="application/json")

    if not 'name' in params:
        return HttpResponse(json.dumps({"result": "error", "value": "Please specify the uploaded file name"}), content_type="application/json")
    if not 'type' in params:
        return HttpResponse(json.dumps({"result": "error", "value": "Please specify the uploaded file type"}), content_type="application/json")
    if not 'file' in request.FILES:
        return HttpResponse(json.dumps({"result": "error", "value": "Please upload a file"}), content_type="application/json")

    print(params)

    if params['type'] == 'hashfile':
        if not 'hash_type' in params:
            return HttpResponse(json.dumps({"result": "error", "value": "Please specify the hash type"}), content_type="application/json")

        hash_type=int(params["hash_type"])

        hashfile_name = ''.join(random.choice(string.ascii_uppercase + string.digits) for _ in range(12)) + ".hashfile"
        hashfile_path = os.path.join(os.path.dirname(__file__), "..", "Files", "Hashfiles", hashfile_name)

        f = open(hashfile_path, 'w')
        for chunk in request.FILES['file'].chunks():
            f.write(chunk.decode('UTF-8', 'backslashreplace'))
        f.close()

        username_included = "username_included" in params

        hashfile = Hashfile(
            name=request.POST['name'],
            hashfile=hashfile_name,
            hash_type=hash_type,
            line_count=0,
            cracked_count = 0,
            username_included=username_included,
        )
        hashfile.save()
        init_hashfile_locks(hashfile)

        # Update the new file with the potfile, this may take a while, but it is processed in a background task
        import_hashfile_task.delay(hashfile.id)
    elif params['type'] == 'wordlist':
            f = request.FILES["file"]
            wordlist_file = f.read()

            Hashcat.upload_wordlist(params['name'], wordlist_file)
    elif params['type'] == 'rule':
            f = request.FILES["file"]
            rule_file = f.read()

            Hashcat.upload_rule(params['name'], rule_file)
    elif params['type'] == 'mask':
            f = request.FILES["file"]
            mask_file = f.read()

            Hashcat.upload_mask(params['name'], mask_file)

    return HttpResponse(json.dumps({"result": "success"}), content_type="application/json")
