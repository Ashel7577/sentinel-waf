"""Echo app: returns every value Flask parsed out of the request."""
import sys
from flask import Flask, request, jsonify

app = Flask(__name__)


def flatten(v, out):
    if isinstance(v, dict):
        for k, x in v.items():
            out.append(str(k))
            flatten(x, out)
    elif isinstance(v, list):
        for x in v:
            flatten(x, out)
    elif v is not None:
        out.append(str(v))


@app.route("/", defaults={"path": ""}, methods=["GET", "POST", "PUT"])
@app.route("/<path:path>", methods=["GET", "POST", "PUT"])
def echo(path):
    seen = []
    for k in request.args:
        seen += [k] + request.args.getlist(k)
    for k in request.form:
        seen += [k] + request.form.getlist(k)
    for k, f in request.files.items():
        seen += [k, f.filename or "", f.read().decode("utf-8", "replace")]
    flatten(request.get_json(silent=True), seen)
    return jsonify(seen=seen)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(sys.argv[1]))
