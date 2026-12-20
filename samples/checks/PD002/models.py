"""Made-up model for the samples. The personal data index reads it."""

from django.db import models


class Customer(models.Model):
    phone = models.CharField(max_length=20)
    email = models.EmailField()
    email_template = models.CharField(max_length=50)
