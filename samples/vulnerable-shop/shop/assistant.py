"""Drafts replies to customers with an AI model."""

import openai

client = openai.OpenAI()


def draft_reply(customer, question):
    prompt = f"Write a short, kind reply to {customer.email} about: {question}"
    response = client.chat.completions.create(
        model="gpt-x",
        messages=[{"role": "user", "content": prompt}],
    )
    return response.choices[0].message.content
