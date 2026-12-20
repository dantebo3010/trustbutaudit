import openai
from shop.privacy import mask_phone

client = openai.OpenAI()


def draft(customer):
    safe = mask_phone(customer.phone)
    return client.chat.completions.create(model="gpt-x", messages=[{"content": safe}])
