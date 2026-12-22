from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("Hashcat", "0009_session_recovery_state"),
    ]

    operations = [
        migrations.AddField(
            model_name="session",
            name="configuration_hash",
            field=models.CharField(default="", max_length=64),
        ),
    ]
