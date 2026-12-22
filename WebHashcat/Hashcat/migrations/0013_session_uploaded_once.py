from django.db import migrations, models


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
    ]
