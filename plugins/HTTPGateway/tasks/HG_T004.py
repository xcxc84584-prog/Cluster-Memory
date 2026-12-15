"""Bounded SSE head subscription. Resync by authorized query, never replay records."""
import time
from common import require

def CP(headers):
    values=headers.get_all("Last-Event-ID") or ["0"]
    require(len(values)==1 and values[0].isascii() and values[0].isdigit()
            and len(values[0])<=19,"INVALID_ARGUMENT","Invalid event cursor")
    return int(values[0])

def AE(handler,session,reader):
    cursor=CP(handler.headers)
    slots=handler.server.streams
    require(slots.acquire(False),"RATE_LIMIT","Subscription capacity reached")
    try:
        for n in range(3):
            if n:time.sleep(1)
            session.VU(handler.headers)
            data=reader("MainCore","log.browse",{"head":"1"})
            require(data.get("schema")=="trlog-head/1","PROTOCOL_ERROR","Invalid log head")
            head=int(data["through"])
            if head!=cursor:break
        session.VU(handler.headers)
        event="reset" if head<cursor else "heartbeat" if head==cursor else "head"
        frame=f"retry: 1000\nid: {head}\nevent: {event}\ndata: {head}\n\n"
        handler.response(200,frame.encode("ascii"),"text/event-stream")
    finally:
        slots.release()
