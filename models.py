from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import CheckConstraint

db = SQLAlchemy()

class Voter(db.Model):
    __table_args__ = (
        CheckConstraint("length(id_number) = 13",        name="ck_voter_id_length"),
        CheckConstraint("age >= 18",                     name="ck_voter_min_age"),
        CheckConstraint("gender IN ('Male','Female','Other')", name="ck_voter_gender"),
        CheckConstraint("length(cellphone) = 10",        name="ck_voter_cell_length"),
    )
    id        = db.Column(db.Integer, primary_key=True)
    username  = db.Column(db.String(80),  unique=True, nullable=False)
    password  = db.Column(db.String(200), nullable=False)
    name      = db.Column(db.String(80),  nullable=False)
    surname   = db.Column(db.String(80),  nullable=False)
    age       = db.Column(db.Integer,     nullable=False)
    id_number = db.Column(db.String(13),  unique=True, nullable=False)
    dob       = db.Column(db.String(10),  nullable=False)
    gender    = db.Column(db.String(10),  nullable=False)
    # New contact and recovery fields
    email     = db.Column(db.String(120), unique=True, nullable=False)
    cellphone = db.Column(db.String(10),  unique=True, nullable=False)
    
    vote      = db.relationship('Vote', backref='voter', uselist=False)

class Admin(db.Model):
    id       = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80),  unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)

class Candidate(db.Model):
    __table_args__ = (
        CheckConstraint("length(name) >= 2",    name="ck_candidate_name_len"),
        CheckConstraint("length(surname) >= 2", name="ck_candidate_surname_len"),
        CheckConstraint("length(party) >= 2",   name="ck_candidate_party_len"),
    )
    id       = db.Column(db.Integer, primary_key=True)
    name     = db.Column(db.String(80),  nullable=False)
    surname  = db.Column(db.String(80),  nullable=False)
    party    = db.Column(db.String(120), nullable=False)
    username = db.Column(db.String(80),  unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)
    votes    = db.relationship('Vote', backref='candidate')

class Vote(db.Model):
    id           = db.Column(db.Integer, primary_key=True)
    voter_id     = db.Column(db.Integer, db.ForeignKey('voter.id'),     unique=True, nullable=False)
    candidate_id = db.Column(db.Integer, db.ForeignKey('candidate.id'),              nullable=False)