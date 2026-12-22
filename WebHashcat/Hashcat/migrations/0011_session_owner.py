from django.db import migrations, models
import django.db.models.deletion


def copy_hashfile_owners(apps, schema_editor):
    Session = apps.get_model("Hashcat", "Session")
    for session in Session.objects.select_related("hashfile").all():
        if session.hashfile_id and session.hashfile:
            session.owner_id = session.hashfile.owner_id
            session.save(update_fields=["owner"])


class Migration(migrations.Migration):

    dependencies = [
        ("Hashcat", "0010_session_configuration_hash"),
    ]

    operations = [
        migrations.AddField(
            model_name="session",
            name="owner",
            field=models.ForeignKey(
                null=True,
                on_delete=django.db.models.deletion.SET_NULL,
                to="auth.user",
            ),
        ),
        migrations.RunPython(copy_hashfile_owners, migrations.RunPython.noop),
    ]
