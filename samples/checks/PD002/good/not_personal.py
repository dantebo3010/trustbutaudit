import openai

client = openai.OpenAI()


def from_template(customer):
    # email_template only looks personal; the index blocks it.
    prompt = f"Improve this template: {customer.email_template}"
    return client.chat.completions.create(model="gpt-x", messages=[{"content": prompt}])


def by_id(customer):
    return client.responses.create(model="gpt-x", input=f"Order count for {customer.id}")


def overwritten(customer):
    text = customer.email
    text = "Write a friendly greeting."
    return client.responses.create(model="gpt-x", input=text)
