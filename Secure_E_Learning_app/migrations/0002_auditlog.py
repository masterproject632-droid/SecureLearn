from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):

    dependencies = [
        ('Secure_E_Learning_app', '0001_initial'),
    ]

    operations = [
        migrations.CreateModel(
            name='AuditLog',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('action', models.CharField(choices=[
                    ('login', 'User Login'),
                    ('logout', 'User Logout'),
                    ('register', 'User Registration'),
                    ('enroll', 'Course Enrollment'),
                    ('payment', 'Payment Processed'),
                    ('grade', 'Assignment Graded'),
                    ('submit', 'Assignment Submitted'),
                    ('access_denied', 'Access Denied'),
                    ('password_change', 'Password Changed'),
                    ('profile_update', 'Profile Updated'),
                ], max_length=20)),
                ('description', models.TextField()),
                ('ip_address', models.GenericIPAddressField(blank=True, null=True)),
                ('timestamp', models.DateTimeField(auto_now_add=True)),
                ('user', models.ForeignKey(
                    blank=True, null=True,
                    on_delete=django.db.models.deletion.SET_NULL,
                    related_name='audit_logs',
                    to=settings.AUTH_USER_MODEL,
                )),
            ],
            options={
                'ordering': ['-timestamp'],
            },
        ),
    ]
