from django.db import models
from django.db.models.signals import pre_delete
from django.dispatch import receiver
from django.core.exceptions import ValidationError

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
    from Utils.session_coordinator import cancel_session

    for session in Session.objects.filter(node=instance):
        cancel_session(session, "Assigned node deleted")
        if session.cancel_pending:
            raise ValidationError(
                "Node cannot be deleted while an assigned session is unavailable"
            )
        session.node = None
        session.last_error = "Assigned node deleted"
        session.save(update_fields=["node", "last_error"])
