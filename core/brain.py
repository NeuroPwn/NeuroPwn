def call_llm(
    system_prompt: str,
    messages: list[dict],
    tools: list[dict] | None = None,
    temperature: float = 0.1,
    response_format: str = "json"
) -> dict:
    """Returns {'content': str, 'tool_calls': list[dict], 'usage': dict}"""