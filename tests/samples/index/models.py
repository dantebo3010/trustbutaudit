from dataclasses import dataclass

from django.db import models
from pydantic import BaseModel


class Customer(models.Model):
    email = models.EmailField()
    loyalty_ref = models.CharField(max_length=10)
    _secret_phone = 1

    class Meta:
        db_table = "customer"


class Patient(BaseModel):
    aadhaar_number: str
    diagnosis: str


@dataclass
class Employee:
    phoneNumber: str
    salary: int


class Plain:
    email = "not a model"
