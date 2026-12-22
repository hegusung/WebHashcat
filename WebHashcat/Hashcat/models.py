from django.db import models
from django.contrib.auth.models import User
from django.db.models.signals import pre_delete
from django.dispatch import receiver

from Nodes.models import Node


# Create your models here.

class Hashfile(models.Model):
    owner = models.ForeignKey(User, on_delete=models.CASCADE)  # Link to user
    name = models.CharField(max_length=30)
    hashfile = models.CharField(max_length=30)
    hash_type = models.IntegerField()
    line_count = models.IntegerField()
    cracked_count = models.IntegerField(default=0)
    username_included = models.BooleanField()

@receiver(pre_delete, sender=Hashfile)
def cancel_hashfile_sessions(sender, instance, **kwargs):
    from Utils.session_coordinator import cancel_session

    for session in Session.objects.filter(
        hashfile=instance,
        status=Session.STATUS_QUEUED,
    ):
        cancel_session(session, "Source hashfile deleted")


class Session(models.Model):
    STATUS_QUEUED = "Queued"
    STATUS_UPLOADED = "Uploaded"
    STATUS_RUNNING = "Running"
    STATUS_PAUSED = "Paused"
    STATUS_INTERRUPTED = "Interrupted"
    STATUS_FAILED = "Failed"
    STATUS_CANCELLED = "Cancelled"
    STATUS_EXPIRED = "Expired"
    STATUS_DONE = "Done"

    STATUS_CHOICES = [
        (STATUS_QUEUED, STATUS_QUEUED),
        (STATUS_UPLOADED, STATUS_UPLOADED),
        (STATUS_RUNNING, STATUS_RUNNING),
        (STATUS_PAUSED, STATUS_PAUSED),
        (STATUS_INTERRUPTED, STATUS_INTERRUPTED),
        (STATUS_FAILED, STATUS_FAILED),
        (STATUS_CANCELLED, STATUS_CANCELLED),
        (STATUS_EXPIRED, STATUS_EXPIRED),
        (STATUS_DONE, STATUS_DONE),
    ]

    name = models.CharField(max_length=100)
    hashfile = models.ForeignKey(Hashfile, null=True, on_delete=models.SET_NULL)
    hashfile_name = models.CharField(max_length=30, default="")
    owner = models.ForeignKey(User, null=True, on_delete=models.SET_NULL)
    cleanup_hostname = models.CharField(max_length=255, default="")
    cleanup_port = models.IntegerField(null=True, blank=True)
    cleanup_username = models.CharField(max_length=30, default="")
    cleanup_password = models.CharField(max_length=255, default="")
    configuration_hash = models.CharField(max_length=64, default="")
    uploaded_once = models.BooleanField(default=False)
    checkpoint_warning = models.BooleanField(default=False)
    node = models.ForeignKey(Node, null=True, on_delete=models.SET_NULL)
    potfile_line_retrieved = models.IntegerField(default=0)
    crack_type = models.CharField(max_length=20, null=True, blank=True)
    rule = models.CharField(max_length=190, null=True, blank=True)
    wordlist = models.CharField(max_length=190, null=True, blank=True)
    mask = models.CharField(max_length=190, null=True, blank=True)
    custom_words = models.TextField(default="[]", blank=True)
    device_type = models.IntegerField(default=0)
    brain_mode = models.IntegerField(default=0)
    end_timestamp = models.IntegerField(null=True, blank=True)
    hashcat_debug_file = models.BooleanField(default=False)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default=STATUS_QUEUED)
    start_requested = models.BooleanField(default=False)
    last_error = models.TextField(default="", blank=True)
    retry_allowed = models.BooleanField(default=False)
    cancel_pending = models.BooleanField(default=False)
    expiry_pending = models.BooleanField(default=False)
    availability_failures = models.IntegerField(default=0)

class Hash(models.Model):
    hashfile = models.ForeignKey(Hashfile, on_delete=models.CASCADE)
    hash_type = models.IntegerField()
    username = models.CharField(max_length=190, null=True)
    password = models.CharField(max_length=190, null=True)
    hash = models.TextField(max_length=4096, null=True) # Changed from char to text
    hash_hash = models.CharField(max_length=190, null=True) # sha1 of the hash for joins
    password_len = models.IntegerField(null=True)
    password_charset = models.CharField(max_length=100, null=True)
    password_mask = models.CharField(null=True, max_length=190)

    class Meta:
        indexes = [
            models.Index(fields=['hashfile'], name="hashfileid_index"),
            models.Index(fields=['hashfile', 'hash_hash'], name="hashfileid_hash_index"),
            models.Index(fields=['hash_hash', 'hash_type'], name="hash_index"),
        ]

class Search(models.Model):
    owner = models.ForeignKey(User, on_delete=models.CASCADE)  # Link to user
    name = models.CharField(max_length=100)
    status = models.CharField(max_length=100)
    output_lines = models.IntegerField(null=True)
    output_file = models.TextField()
    processing_time = models.IntegerField(null=True)
    json_search_info = models.TextField()
