from django.db import migrations, models


def mark_existing_sessions_uploaded(apps, schema_editor):
    Session = apps.get_model("Hashcat", "Session")
    Session.objects.filter(status="Queued").update(status="Uploaded")


class Migration(migrations.Migration):

    dependencies = [
        ("Hashcat", "0005_auto_20250307_1345"),
    ]

    operations = [
        migrations.AddField(
            model_name="session",
            name="availability_failures",
            field=models.IntegerField(default=0),
        ),
        migrations.AddField(
            model_name="session",
            name="brain_mode",
            field=models.IntegerField(default=0),
        ),
        migrations.AddField(
            model_name="session",
            name="crack_type",
            field=models.CharField(blank=True, max_length=20, null=True),
        ),
        migrations.AddField(
            model_name="session",
            name="custom_words",
            field=models.TextField(blank=True, default="[]"),
        ),
        migrations.AddField(
            model_name="session",
            name="device_type",
            field=models.IntegerField(default=0),
        ),
        migrations.AddField(
            model_name="session",
            name="end_timestamp",
            field=models.IntegerField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="session",
            name="hashcat_debug_file",
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name="session",
            name="last_error",
            field=models.TextField(blank=True, default=""),
        ),
        migrations.AddField(
            model_name="session",
            name="mask",
            field=models.CharField(blank=True, max_length=190, null=True),
        ),
        migrations.AddField(
            model_name="session",
            name="rule",
            field=models.CharField(blank=True, max_length=190, null=True),
        ),
        migrations.AddField(
            model_name="session",
            name="start_requested",
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name="session",
            name="status",
            field=models.CharField(
                choices=[
                    ("Queued", "Queued"),
                    ("Uploaded", "Uploaded"),
                    ("Running", "Running"),
                    ("Paused", "Paused"),
                    ("Interrupted", "Interrupted"),
                    ("Failed", "Failed"),
                    ("Cancelled", "Cancelled"),
                    ("Expired", "Expired"),
                    ("Done", "Done"),
                ],
                default="Queued",
                max_length=20,
            ),
        ),
        migrations.AddField(
            model_name="session",
            name="wordlist",
            field=models.CharField(blank=True, max_length=190, null=True),
        ),
        migrations.RunPython(mark_existing_sessions_uploaded, migrations.RunPython.noop),
    ]
