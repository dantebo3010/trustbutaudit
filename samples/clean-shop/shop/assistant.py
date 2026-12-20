"""Drafts replies to customers with an AI model."""

import openai

client = openai.OpenAI()


def draft_reply(customer, question):
    # Only the question goes to the model, not the customer's contact details.
    prompt = f"Write a short, kind reply to a customer about: {question}"
    response = client.chat.completions.create(
        model="gpt-x",
        messages=[{"role": "user", "content": prompt}],
    )
    return response.choices[0].message.content
