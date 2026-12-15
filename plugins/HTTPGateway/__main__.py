import argparse
from common import Fault
from .runtime import create_server
def main():
    p=argparse.ArgumentParser(description="Cluster Memory development HTTPGateway")
    p.add_argument("--port",type=int,default=8000)
    args=p.parse_args()
    try:server,bootstrap=create_server(args.port)
    except (Fault,OSError):raise SystemExit("Gateway unavailable: initialize MainCore and check local resources.")
    print("Open this single-use local URL within 60 seconds:",flush=True)
    print(server.origin+"/?view=gateway#access="+bootstrap,flush=True)
    try:server.serve_forever()
    except KeyboardInterrupt:pass
    finally:server.server_close()
if __name__=="__main__":main()
