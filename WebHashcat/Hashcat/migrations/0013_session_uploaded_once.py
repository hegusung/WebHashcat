from django.db import migrations, models


def mark_existing_uploaded_sessions(apps, schema_editor):
    Session = apps.get_model("Hashcat", "Session")
    Session.objects.filter(
        status__in=["Uploaded", "Running", "Paused", "Interrupted", "Done"],
        uploaded_once=False,
    ).update(uploaded_once=True)


class Migration(migrations.Migration):

    dependencies = [
        ("Hashcat", "0012_session_cleanup_endpoint"),
    ]

    operations = [
        migrations.AddField(
            model_name="session",
            name="uploaded_once",
            field=models.BooleanField(default=False),
        ),
        migrations.RunPython(mark_existing_uploaded_sessions, migrations.RunPython.noop),
    ]
