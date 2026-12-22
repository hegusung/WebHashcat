from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("Hashcat", "0006_session_availability_failures_session_brain_mode_and_more"),
    ]

    operations = [
        migrations.AddField(
            model_name="session",
            name="retry_allowed",
            field=models.BooleanField(default=False),
        ),
    ]
