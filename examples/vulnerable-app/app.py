# Intentionally vulnerable sample. Do not deploy.
import sqlite3
import subprocess

import yaml
from flask import Flask, request

app = Flask(__name__)
app.config["SECRET_KEY"] = "dev-secret-key-123"


@app.route("/user")
def user():
    conn = sqlite3.connect("shop.db")
    name = request.args.get("name")
    # SQL injection: string formatting in a query
    rows = conn.execute("SELECT * FROM users WHERE name = '%s'" % name).fetchall()
    return str(rows)


@app.route("/backup")
def backup():
    target = request.args.get("dir")
    # command injection
    subprocess.call("tar czf /tmp/backup.tgz " + target, shell=True)
    return "ok"


@app.route("/import", methods=["POST"])
def import_config():
    # unsafe YAML deserialization
    return str(yaml.load(request.data, Loader=yaml.Loader))


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
