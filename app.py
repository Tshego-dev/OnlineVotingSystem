from flask import Flask, request, jsonify, render_template, redirect, url_for
from flask_jwt_extended import (
    JWTManager, create_access_token,
    jwt_required, get_jwt_identity, get_jwt
)
from models import db, Voter, Admin, Candidate, Vote
from auth import hash_password, check_password
from functools import wraps
from datetime import datetime
from collections import defaultdict
import time
import re
import os
import random

os.umask(0o002)  # ensure DB file is created with rw-rw-r-- permissions

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///voting.db"
app.config["JWT_SECRET_KEY"] = "change-this-secret-in-production"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db.init_app(app)
jwt = JWTManager(app)

# ── Global Stores ────────────────────────────────────────────────────────────
_login_attempts: dict = defaultdict(list)
_reset_codes: dict = {}  # Format: { email: {"code": "123456", "expires": timestamp} }

# ── Rate limiting (max 5 login attempts per IP per 60s) ───────────────────────

def is_rate_limited(ip: str) -> bool:
    now = time.time()
    _login_attempts[ip] = [t for t in _login_attempts[ip] if now - t < 60]
    if len(_login_attempts[ip]) >= 5:
        return True
    _login_attempts[ip].append(now)
    return False

# ── Helpers ───────────────────────────────────────────────────────────────────

def voter_required(fn):
    @wraps(fn)
    @jwt_required()
    def wrapper(*args, **kwargs):
        if get_jwt().get("role") != "voter":
            return jsonify(error="Voters only"), 403
        return fn(*args, **kwargs)
    return wrapper

def admin_required(fn):
    @wraps(fn)
    @jwt_required()
    def wrapper(*args, **kwargs):
        if get_jwt().get("role") != "admin":
            return jsonify(error="Admins only"), 403
        return fn(*args, **kwargs)
    return wrapper

# ── Pages ─────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return redirect(url_for("login_page"))

@app.route("/login")
def login_page():
    return render_template("login.html")

@app.route("/vote")
def vote_page():
    return render_template("vote.html")

@app.route("/admin")
def admin_page():
    return render_template("admin.html")

@app.route("/candidate/dashboard")
def candidate_dashboard_page():
    return render_template("candidate.html")

@app.route("/admin/db-viewer")
def db_viewer_page():
    return render_template("db_viewer.html")

# ── Validation helper ─────────────────────────────────────────────────────────

def validate_voter(data: dict) -> str | None:
    required = ["name", "surname", "age", "id_number", "dob", "gender", "username", "password", "email", "cellphone"]
    for field in required:
        if not data.get(field) and data.get(field) != 0:
            return f"'{field}' is required"
    if not re.fullmatch(r"[A-Za-z]{2,80}", data["name"]):
        return "Name must be 2–80 letters only"
    if not re.fullmatch(r"[A-Za-z]{2,80}", data["surname"]):
        return "Surname must be 2–80 letters only"
    if not re.fullmatch(r"\d{13}", str(data["id_number"])):
        return "ID number must be exactly 13 digits"
    
    # Email and Cellphone Validation logic
    if not re.match(r"[^@]+@[^@]+\.[^@]+", data["email"]):
        return "Invalid email format"
    if not re.fullmatch(r"0\d{9}", str(data["cellphone"])):
        return "Cellphone must be 10 digits starting with 0"

    try:
        age = int(data["age"])
        if age < 18 or age > 120:
            return "Age must be between 18 and 120"
    except (ValueError, TypeError):
        return "Age must be a valid number"
    if data["gender"] not in ("Male", "Female", "Other"):
        return "Gender must be Male, Female, or Other"
    try:
        datetime.strptime(data["dob"], "%Y-%m-%d")
    except ValueError:
        return "Date of birth must be in YYYY-MM-DD format"
    if len(data["username"]) < 3 or len(data["username"]) > 80:
        return "Username must be 3–80 characters"
    if len(data["password"]) < 6:
        return "Password must be at least 6 characters"
    return None

# ── Voter Auth & Recovery ─────────────────────────────────────────────────────

@app.route("/api/voter/register", methods=["POST"])
def voter_register():
    data = request.get_json(force=True, silent=True)
    if not data:
        return jsonify(error="Invalid request body"), 400
    error = validate_voter(data)
    if error:
        return jsonify(error=error), 400
    if Voter.query.filter_by(username=data["username"]).first():
        return jsonify(error="Username already exists"), 409
    if Voter.query.filter_by(id_number=data["id_number"]).first():
        return jsonify(error="ID number already registered"), 409
    if Voter.query.filter_by(email=data["email"]).first():
        return jsonify(error="Email already registered"), 409

    db.session.add(Voter(
        username=data["username"],
        password=hash_password(data["password"]),
        name=data["name"].strip(),
        surname=data["surname"].strip(),
        age=int(data["age"]),
        id_number=data["id_number"],
        dob=data["dob"],
        gender=data["gender"],
        email=data["email"].strip(),
        cellphone=data["cellphone"].strip()
    ))
    db.session.commit()
    return jsonify(message="Registered successfully"), 201

@app.route("/api/voter/login", methods=["POST"])
def voter_login():
    if is_rate_limited(request.remote_addr):
        return jsonify(error="Too many login attempts. Please wait 60 seconds."), 429
    data = request.get_json(force=True, silent=True)
    if not data:
        return jsonify(error="Invalid request body"), 400
    voter = Voter.query.filter_by(username=data.get("username", "")).first()
    if not voter or not check_password(data.get("password", ""), voter.password):
        return jsonify(error="Invalid credentials"), 401
    token = create_access_token(identity=str(voter.id), additional_claims={"role": "voter"})
    return jsonify(access_token=token)

@app.route("/api/voter/forgot-password", methods=["POST"])
def forgot_password():
    data = request.get_json()
    email = data.get("email")
    voter = Voter.query.filter_by(email=email).first()
    if not voter:
        return jsonify(error="Email not found"), 404
    
    otp = str(random.randint(100000, 999999))
    _reset_codes[email] = {"code": otp, "expires": time.time() + 600}
    return jsonify(message="OTP sent to registered contacts", debug_otp=otp)


# ── Candidate Auth ────────────────────────────────────────────────────────────

@app.route("/api/candidate/register", methods=["POST"])
def candidate_register():
    data = request.get_json(force=True, silent=True)
    if not data:
        return jsonify(error="Invalid request body"), 400
    for field in ["name", "surname", "party", "username", "password"]:
        if not data.get(field, "").strip():
            return jsonify(error=f"'{field}' is required"), 400
    if not re.fullmatch(r"[A-Za-z]{2,80}", data["name"].strip()):
        return jsonify(error="Name must be 2–80 letters only"), 400
    if not re.fullmatch(r"[A-Za-z]{2,80}", data["surname"].strip()):
        return jsonify(error="Surname must be 2–80 letters only"), 400
    if len(data["party"].strip()) < 2:
        return jsonify(error="Party name must be at least 2 characters"), 400
    if len(data["username"].strip()) < 3:
        return jsonify(error="Username must be at least 3 characters"), 400
    if len(data["password"]) < 6:
        return jsonify(error="Password must be at least 6 characters"), 400
    if Candidate.query.filter_by(username=data["username"].strip()).first():
        return jsonify(error="Username already exists"), 409
    db.session.add(Candidate(
        name=data["name"].strip(),
        surname=data["surname"].strip(),
        party=data["party"].strip(),
        username=data["username"].strip(),
        password=hash_password(data["password"])
    ))
    db.session.commit()
    return jsonify(message="Candidate registered successfully"), 201

@app.route("/api/candidate/login", methods=["POST"])
def candidate_login():
    if is_rate_limited(request.remote_addr):
        return jsonify(error="Too many login attempts. Please wait 60 seconds."), 429
    data = request.get_json(force=True, silent=True)
    if not data:
        return jsonify(error="Invalid request body"), 400
    candidate = Candidate.query.filter_by(username=data.get("username", "")).first()
    if not candidate or not check_password(data.get("password", ""), candidate.password):
        return jsonify(error="Invalid credentials"), 401
    token = create_access_token(identity=str(candidate.id), additional_claims={"role": "candidate"})
    return jsonify(access_token=token)

# ── Admin Auth ────────────────────────────────────────────────────────────────

@app.route("/api/admin/login", methods=["POST"])
def admin_login():
    if is_rate_limited(request.remote_addr):
        return jsonify(error="Too many login attempts. Please wait 60 seconds."), 429
    data = request.get_json(force=True, silent=True)
    if not data:
        return jsonify(error="Invalid request body"), 400
    admin = Admin.query.filter_by(username=data.get("username", "")).first()
    if not admin or not check_password(data.get("password", ""), admin.password):
        return jsonify(error="Invalid credentials"), 401
    token = create_access_token(identity=str(admin.id), additional_claims={"role": "admin"})
    return jsonify(access_token=token)

# ── Voter API ────────────────────────────────────────────────────────────────

@app.route("/api/voter/me", methods=["GET"])
@voter_required
def voter_me():
    voter_id = int(get_jwt_identity())
    voter = Voter.query.get_or_404(voter_id)
    return jsonify(
        name=voter.name,
        surname=voter.surname,
        has_voted=voter.vote is not None
    )

# ── Voting API ────────────────────────────────────────────────────────────────

@app.route("/api/candidates", methods=["GET"])
@voter_required
def get_candidates():
    candidates = Candidate.query.all()
    return jsonify([{"id": c.id, "name": c.name, "surname": c.surname, "party": c.party} for c in candidates])

@app.route("/api/vote", methods=["POST"])
@voter_required
def cast_vote():
    voter_id = int(get_jwt_identity())
    if Vote.query.filter_by(voter_id=voter_id).first():
        return jsonify(error="You have already voted"), 409
    data = request.get_json()
    candidate = Candidate.query.get(data["candidate_id"])
    if not candidate:
        return jsonify(error="Candidate not found"), 404
    db.session.add(Vote(voter_id=voter_id, candidate_id=candidate.id))
    db.session.commit()
    return jsonify(message=f"Vote cast for {candidate.name} {candidate.surname}")

@app.route("/api/results", methods=["GET"])
@voter_required
def results():
    candidates = Candidate.query.all()
    total = Vote.query.count()
    data = [
        {
            "id": c.id,
            "name": f"{c.name} {c.surname}",
            "party": c.party,
            "votes": len(c.votes),
            "percent": round(len(c.votes) / total * 100, 1) if total else 0
        }
        for c in candidates
    ]
    data.sort(key=lambda x: x["votes"], reverse=True)
    return jsonify(results=data, total_votes=total)

# ── Candidate API ────────────────────────────────────────────────────────────

@app.route("/api/candidate/my-results", methods=["GET"])
@jwt_required()
def candidate_my_results():
    if get_jwt().get("role") != "candidate":
        return jsonify(error="Candidates only"), 403
    candidate_id = int(get_jwt_identity())
    candidate = Candidate.query.get_or_404(candidate_id)
    total = Vote.query.count()
    my_votes = len(candidate.votes)
    percent = round(my_votes / total * 100, 1) if total else 0
    return jsonify(
        name=candidate.name,
        surname=candidate.surname,
        party=candidate.party,
        my_votes=my_votes,
        total_votes=total,
        percent=percent
    )

# ── Admin API ─────────────────────────────────────────────────────────────────

@app.route("/api/admin/candidates", methods=["GET"])
@admin_required
def admin_get_candidates():
    candidates = Candidate.query.all()
    return jsonify([{
        "id": c.id, "name": c.name, "surname": c.surname,
        "party": c.party, "votes": len(c.votes)
    } for c in candidates])

@app.route("/api/admin/candidates/<int:cid>", methods=["DELETE"])
@admin_required
def delete_candidate(cid):
    candidate = Candidate.query.get_or_404(cid)
    if len(candidate.votes) > 0:
        return jsonify(error="Cannot remove a candidate who has already received votes"), 403
    db.session.delete(candidate)
    db.session.commit()
    return jsonify(message="Candidate removed")

@app.route("/api/admin/results", methods=["GET"])
@admin_required
def admin_results():
    candidates = Candidate.query.all()
    total = Vote.query.count()
    data = [
        {"id": c.id, "name": f"{c.name} {c.surname}", "party": c.party,
         "votes": len(c.votes), "percent": round(len(c.votes) / total * 100, 1) if total else 0}
        for c in candidates
    ]
    data.sort(key=lambda x: x["votes"], reverse=True)
    return jsonify(results=data, total_votes=total)

@app.route("/api/admin/eligible", methods=["GET"])
@admin_required
def eligible_voters():
    voters = Voter.query.filter(Voter.vote == None).all()
    return jsonify([
        {"name": v.name, "surname": v.surname, "id_number": v.id_number,
         "dob": v.dob, "gender": v.gender, "username": v.username}
        for v in voters
    ])

@app.route("/api/admin/voters", methods=["GET"])
@admin_required
def list_voters():
    voters = Voter.query.all()
    return jsonify([
        {
            "id": v.id,
            "username": v.username,
            "name": v.name,
            "surname": v.surname,
            "id_number": v.id_number,
            "dob": v.dob,
            "gender": v.gender,
            "has_voted": v.vote is not None,
            "voted_for": f"{v.vote.candidate.name} {v.vote.candidate.surname}" if v.vote else None
        }
        for v in voters
    ])

@app.route("/api/admin/voters/<int:vid>", methods=["DELETE"])
@admin_required
def remove_voter(vid):
    voter = Voter.query.get_or_404(vid)
    if voter.vote:
        Vote.query.filter_by(voter_id=vid).delete()
    db.session.delete(voter)
    db.session.commit()
    return jsonify(message="Voter removed")

@app.route("/api/admin/report", methods=["GET"])
@admin_required
def election_report():
    candidates = Candidate.query.all()
    total = Vote.query.count()
    total_registered = Voter.query.count()
    total_voted = Voter.query.filter(Voter.vote != None).count()
    turnout = round(total_voted / total_registered * 100, 1) if total_registered else 0
    results = [
        {"name": f"{c.name} {c.surname}", "party": c.party,
         "votes": len(c.votes), "percent": round(len(c.votes) / total * 100, 1) if total else 0}
        for c in candidates
    ]
    results.sort(key=lambda x: x["votes"], reverse=True)
    winner = results[0] if results and results[0]["votes"] > 0 else None
    return jsonify(
        total_registered=total_registered,
        total_voted=total_voted,
        turnout=turnout,
        total_votes=total,
        results=results,
        winner=winner
    )

@app.route("/api/admin/activity", methods=["GET"])
@admin_required
def voting_activity():
    total_registered = Voter.query.count()
    total_voted = Voter.query.filter(Voter.vote != None).count()
    not_voted = total_registered - total_voted
    turnout = round(total_voted / total_registered * 100, 1) if total_registered else 0
    return jsonify(
        total_registered=total_registered,
        total_voted=total_voted,
        not_voted=not_voted,
        turnout=turnout
    )

@app.route("/api/admin/view-table/<table>")
@admin_required
def view_table(table):
    allowed = {"voter": Voter, "admin": Admin, "candidate": Candidate, "vote": Vote}
    model = allowed.get(table.lower())
    if not model:
        return jsonify(error=f"Unknown table '{table}'. Allowed: {list(allowed.keys())}"), 404
    rows = model.query.all()
    if not rows:
        return jsonify(columns=[], rows=[])
    columns = [c.name for c in model.__table__.columns]
    data = [{col: getattr(row, col) for col in columns} for row in rows]
    return jsonify(columns=columns, rows=data)

@app.route("/api/admin/reset", methods=["POST"])
@admin_required
def reset_votes():
    Vote.query.delete()
    db.session.commit()
    return jsonify(message="All votes cleared")

# ── Init ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    with app.app_context():
        db.create_all()
        if not Admin.query.filter_by(username="admin").first():
            db.session.add(Admin(username="admin", password=hash_password("admin123")))
            db.session.commit()
            print("Default admin created — username: admin, password: admin123")
    app.run(debug=True)