"""Optional local stdio MCP adapter for the opt-in ABC beta route.
Run only under the authorized local test account. No arbitrary shell tool.
Requires the MCP Python SDK in the host's approved environment.
"""
from common import call
import security_client
def abc_execute(command:dict,data:str="")->dict:
    """Execute a scoped ABC CRUD request using the enrolled local session.
    Binary input is base64. No permission grants or source claims accepted.
    """
    payload={"command":command}
    if data:payload["data"]=data
    return call("MainCore","abc.execute",payload,session=security_client.session())
def main():
    from mcp.server.fastmcp import FastMCP
    server=FastMCP("Cluster Memory ABC Beta")
    server.tool()(abc_execute)
    server.run(transport="stdio")
if __name__=="__main__":main()
