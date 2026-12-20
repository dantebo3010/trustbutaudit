"""Known limit: the detector does not follow data into another function.

The email below does reach a model call, inside `ask`. The detector checks one
function at a time, so it reports nothing here. This file pins that documented
limit; if the detector learns to follow calls, move this case to bad/.
"""

import openai

client = openai.OpenAI()


def ask(text):
    return client.responses.create(model="gpt-x", input=text)


def draft(customer):
    return ask(customer.email)
