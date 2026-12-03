"""Minimal local stand-in for AWS STS GetCallerIdentity.

`terraform plan` with the real AWS provider needs exactly one AWS API call
for this repository: the aws_caller_identity data source. Everything else
in the plan is computed locally. This stub answers that one call with a
fixed placeholder account so a real plan (real provider schema, defaults
and validation) can be rendered to JSON in CI and checked with Conftest.

It answers every request with the same response and binds to 127.0.0.1
only. It is not an AWS emulator.
"""

import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

ACCOUNT_ID = "111111111111"
BODY = f"""<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetCallerIdentityResult>
    <Arn>arn:aws:iam::{ACCOUNT_ID}:user/ci-plan-stub</Arn>
    <UserId>AIDASTUBSTUBSTUBSTUB0</UserId>
    <Account>{ACCOUNT_ID}</Account>
  </GetCallerIdentityResult>
  <ResponseMetadata><RequestId>00000000-0000-0000-0000-000000000000</RequestId></ResponseMetadata>
</GetCallerIdentityResponse>""".encode()


class Handler(BaseHTTPRequestHandler):
    def _reply(self):
        length = int(self.headers.get("Content-Length") or 0)
        request = self.rfile.read(length).decode(errors="replace")
        if "Action=GetCallerIdentity" not in request:
            self.send_response(400)
            self.end_headers()
            sys.stderr.write(f"sts_stub: unexpected request: {request[:200]}\n")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)

    do_POST = _reply

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()
