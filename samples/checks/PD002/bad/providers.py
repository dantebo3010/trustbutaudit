import anthropic
import litellm
import openai
from langchain_openai import ChatOpenAI
from litellm import completion

client = openai.OpenAI()
claude = anthropic.Anthropic()
llm = ChatOpenAI()


def draft_reply(customer):
    return client.chat.completions.create(  # expect: PD002
        model="gpt-x",
        messages=[{"role": "user", "content": f"Write to {customer.email}"}],
    )


def draft_response(customer):
    return client.responses.create(model="gpt-x", input=customer.phone)  # expect: PD002


def ask_claude(customer):
    prompt = "Summarise the history of " + customer.email
    messages = [{"role": "user", "content": prompt}]
    return claude.messages.create(model="c", max_tokens=9, messages=messages)  # expect: PD002


def via_litellm(customer):
    body = [{"role": "user", "content": customer.phone}]
    return completion(model="x", messages=body)  # expect: PD002


async def via_litellm_async(customer):
    content = "Call %s" % customer.phone
    return await litellm.acompletion(model="x", messages=[{"content": content}])  # expect: PD002


def via_langchain(customer):
    question = f"Who owns {customer.email}?"
    return llm.invoke(question)  # expect: PD002
