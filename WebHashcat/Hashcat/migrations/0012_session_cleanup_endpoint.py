from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("Hashcat", "0011_session_owner"),
    ]

    operations = [
        migrations.AddField(
            model_name="session",
            name="cleanup_hostname",
            field=models.CharField(default="", max_length=255),
        ),
        migrations.AddField(
            model_name="session",
            name="cleanup_password",
            field=models.CharField(default="", max_length=255),
        ),
        migrations.AddField(
            model_name="session",
            name="cleanup_port",
            field=models.IntegerField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="session",
            name="cleanup_username",
            field=models.CharField(default="", max_length=30),
        ),
    ]
