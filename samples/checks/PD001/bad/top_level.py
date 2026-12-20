from shop.models import Customer

first = Customer.objects.first()
print(first.phone)  # expect: PD001
