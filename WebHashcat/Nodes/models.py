from django.db import models
from django.db.models.signals import pre_delete
from django.dispatch import receiver

# Create your models here.

class Node(models.Model):
    name = models.CharField(max_length=30)
    hostname = models.CharField(max_length=255)
    port = models.IntegerField()
    username = models.CharField(max_length=30)
    password = models.CharField(max_length=255)


@receiver(pre_delete, sender=Node)
def cancel_node_sessions(sender, instance, **kwargs):
    from Hashcat.models import Session

    Session.objects.filter(node=instance).update(
        node=None,
        status=Session.STATUS_CANCELLED,
        start_requested=False,
        last_error="Assigned node deleted",
    )
