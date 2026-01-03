from flask import Flask, request, jsonify, send_from_directory
import random

app = Flask(__name__, static_folder="static", static_url_path="")

# === Public parameters (same on client and server) ===
# Smallish prime for demo (NOT secure for real life)
P = 208351617316091241234326746312124448251235562226470491514186331217050270460481
G = 2
Q = P - 1  # group order ~ p-1

# In-memory "database"
users = {}      # username -> {"y": int}
sessions = {}   # username -> {"t": int, "c": int}


@app.route("/")
def index():
    return send_from_directory("static", "index.html")


@app.route("/api/register", methods=["POST"])
def register():
    data = request.get_json()
    username = data.get("username")
    y_str = data.get("y")

    if not username or not y_str:
        return jsonify({"ok": False, "error": "Missing username or y"}), 400

    if username in users:
        return jsonify({"ok": False, "error": "User already exists"}), 400

    try:
        y = int(y_str)
    except ValueError:
        return jsonify({"ok": False, "error": "Invalid y"}), 400

    users[username] = {"y": y}
    return jsonify({"ok": True, "message": "Registered successfully"})


@app.route("/api/auth/challenge", methods=["POST"])
def auth_challenge():
    data = request.get_json()
    username = data.get("username")
    t_str = data.get("t")

    if username not in users:
        return jsonify({"ok": False, "error": "Unknown user"}), 400

    if not t_str:
        return jsonify({"ok": False, "error": "Missing t"}), 400

    try:
        t = int(t_str)
    except ValueError:
        return jsonify({"ok": False, "error": "Invalid t"}), 400

    # Generate random challenge c
    c = random.randrange(1, Q)  # in [1, Q-1]

    sessions[username] = {"t": t, "c": c}

    return jsonify({"ok": True, "c": str(c)})


@app.route("/api/auth/verify", methods=["POST"])
def auth_verify():
    data = request.get_json()
    username = data.get("username")
    s_str = data.get("s")

    if username not in sessions or username not in users:
        return jsonify({"ok": False, "error": "No active session or unknown user"}), 400

    if not s_str:
        return jsonify({"ok": False, "error": "Missing s"}), 400

    try:
        s = int(s_str)
    except ValueError:
        return jsonify({"ok": False, "error": "Invalid s"}), 400

    t = sessions[username]["t"]
    c = sessions[username]["c"]
    y = users[username]["y"]

    # Verify: g^s ?= t * y^c (mod p)
    left = pow(G, s, P)
    right = (t * pow(y, c, P)) % P

    success = (left == right)

    # Clean up session (one-time proof)
    del sessions[username]

    if success:
        return jsonify({"ok": True, "message": "Authentication successful"})
    else:
        return jsonify({"ok": False, "message": "Authentication failed"}), 401


if __name__ == "__main__":
    # For demo only
    app.run(debug=True)
