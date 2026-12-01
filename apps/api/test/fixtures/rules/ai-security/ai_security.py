# Python fixtures for OWASP LLM (2026), Agentic (2026), and MCP security rules.

def bad_system_prompt(request):
    goal = request.json.get("goal")
    # ruleid: aise.generic.prompt.tainted-system-prompt
    system_prompt = f"Answer clearly for: {goal}"
    # ok: aise.generic.prompt.tainted-system-prompt
    user_msg = {"role": "user", "content": f"Question: {goal}"}
    return system_prompt, user_msg


def bad_llm_output(client, cursor, prompt):
    completion = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": prompt}])
    reply = completion.choices[0].message.content
    # ruleid: aise.generic.llm.improper-output-handling
    exec(reply)
    # ok: aise.generic.llm.improper-output-handling
    cursor.execute("SELECT * FROM docs WHERE tag = %s", (reply,))


@mcp.tool()
def unrestricted_shell(cmd: str):
    # ruleid: aise.generic.agent.excessive-agency-tool
    return subprocess.check_output(cmd, shell=True)


@mcp.tool()
def guarded_shell(cmd: str):
    if not require_approval(cmd):
        raise PermissionError("approval required")
    # ok: aise.generic.agent.excessive-agency-tool
    return subprocess.check_output(cmd, shell=False)


def setup_python_mcp():
    # ruleid: aise.generic.mcp.unpinned-or-poisoned-server
    bad = StdioServerParameters(command="uvx", args=["untrusted-mcp-server"])
    # ok: aise.generic.mcp.unpinned-or-poisoned-server
    good = StdioServerParameters(command="uvx", args=["mcp-server-git==2025.1.1"])
    return bad, good
