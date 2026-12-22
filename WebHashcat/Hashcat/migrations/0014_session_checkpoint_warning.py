from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("Hashcat", "0013_session_uploaded_once"),
    ]

    operations = [
        migrations.AddField(
            model_name="session",
            name="checkpoint_warning",
            field=models.BooleanField(default=False),
        ),
    ]
