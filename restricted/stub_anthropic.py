"""A stand-in for the Anthropic API: plays tool calls to a claude under test,
one a turn, then says done. No key, no network. For test_kid_claude.py."""
import json, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Stub:
    def __init__(self, calls):
        self.calls=list(calls); self.results=[]; self.n=0
        stub=self
        class H(BaseHTTPRequestHandler):
            protocol_version="HTTP/1.1"
            def log_message(self,*a): pass
            def do_GET(self): self._j({"data":[]})
            def do_HEAD(self):
                self.send_response(200); self.send_header("content-length","0"); self.end_headers()
            def _j(self,o,code=200):
                b=json.dumps(o).encode(); self.send_response(code)
                self.send_header("content-type","application/json"); self.send_header("content-length",str(len(b)))
                self.end_headers(); self.wfile.write(b)
            def do_POST(self):
                body=json.loads(self.rfile.read(int(self.headers.get("content-length",0))) or b"{}")
                if "count_tokens" in self.path: return self._j({"input_tokens":10})
                if "/v1/messages" not in self.path: return self._j({})
                tools=[t.get("name") for t in body.get("tools") or []]
                last=body.get("messages",[{}])[-1].get("content")
                if isinstance(last,list):
                    for b in last:
                        if isinstance(b,dict) and b.get("type")=="tool_result":
                            stub.results.append(b)
                main="Bash" in tools
                if main and stub.calls:
                    name,inp=stub.calls.pop(0); stub.n+=1
                    block={"type":"tool_use","id":f"toolu_{stub.n:03d}","name":name,"input":inp}
                    stop="tool_use"
                else:
                    block={"type":"text","text":"done"}; stop="end_turn"
                if not body.get("stream"):
                    return self._j({"id":"msg_1","type":"message","role":"assistant","model":body.get("model"),
                      "content":[block],"stop_reason":stop,"usage":{"input_tokens":1,"output_tokens":1}})
                ev=[]
                ev.append(("message_start",{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":body.get("model"),"content":[],"stop_reason":None,"usage":{"input_tokens":1,"output_tokens":1}}}))
                if stop=="tool_use":
                    ev.append(("content_block_start",{"type":"content_block_start","index":0,"content_block":{**block,"input":{}}}))
                    ev.append(("content_block_delta",{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":json.dumps(block["input"])}}))
                else:
                    ev.append(("content_block_start",{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}))
                    ev.append(("content_block_delta",{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"done"}}))
                ev.append(("content_block_stop",{"type":"content_block_stop","index":0}))
                ev.append(("message_delta",{"type":"message_delta","delta":{"stop_reason":stop},"usage":{"output_tokens":1}}))
                ev.append(("message_stop",{"type":"message_stop"}))
                b="".join(f"event: {k}\ndata: {json.dumps(v)}\n\n" for k,v in ev).encode()
                self.send_response(200); self.send_header("content-type","text/event-stream"); self.send_header("content-length",str(len(b))); self.end_headers(); self.wfile.write(b)
        self.srv=ThreadingHTTPServer(("127.0.0.1",0),H)
        threading.Thread(target=self.srv.serve_forever,daemon=True).start()
        self.url=f"http://127.0.0.1:{self.srv.server_port}"
