from django.db import migrations, models
import django.db.models.deletion


def copy_hashfile_names(apps, schema_editor):
    Session = apps.get_model("Hashcat", "Session")
    for session in Session.objects.select_related("hashfile").all():
        if session.hashfile_id and session.hashfile:
            session.hashfile_name = session.hashfile.name
            session.save(update_fields=["hashfile_name"])


class Migration(migrations.Migration):

    dependencies = [
        ("Hashcat", "0008_session_node_nullable"),
    ]

    operations = [
        migrations.AddField(
            model_name="session",
            name="cancel_pending",
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name="session",
            name="expiry_pending",
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name="session",
            name="hashfile_name",
            field=models.CharField(default="", max_length=30),
        ),
        migrations.AlterField(
            model_name="session",
            name="hashfile",
            field=models.ForeignKey(
                null=True,
                on_delete=django.db.models.deletion.SET_NULL,
                to="Hashcat.hashfile",
            ),
        ),
        migrations.RunPython(copy_hashfile_names, migrations.RunPython.noop),
    ]
