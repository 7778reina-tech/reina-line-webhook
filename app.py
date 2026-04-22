from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route("/")
def home():
    return "reina-line-webhook ok"

@app.route("/callback", methods=["POST"])
def callback():
    body = request.get_json(silent=True)
    print(body, flush=True)
    return jsonify({"ok": True})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=10000)
