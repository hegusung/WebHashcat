from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):

    dependencies = [
        ("Hashcat", "0007_session_retry_allowed"),
    ]

    operations = [
        migrations.AlterField(
            model_name="session",
            name="node",
            field=models.ForeignKey(
                null=True,
                on_delete=django.db.models.deletion.SET_NULL,
                to="Nodes.node",
            ),
        ),
    ]
