from flask import Flask, jsonify, request
from flask_login import LoginManager, login_required, current_user
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = "postgresql://app@db/app"
db = SQLAlchemy(app)
login_manager = LoginManager(app)


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True)
    password_hash = db.Column(db.String(128))


@app.route("/profile")
@login_required
def profile():
    user = User.query.get(current_user.id)
    return jsonify(email=user.email)



class Customer(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120))
    phone = db.Column(db.String(30))


@app.route("/customers", methods=["GET"])
@login_required
def list_customers():
    return jsonify([x.email for x in Customer.query.all()])


class Contact(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120))
    phone = db.Column(db.String(30))


@app.route("/contacts", methods=["GET"])
@login_required
def list_contacts():
    return jsonify([x.email for x in Contact.query.all()])


class Shipment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120))
    phone = db.Column(db.String(30))


@app.route("/shipments", methods=["GET"])
@login_required
def list_shipments():
    return jsonify([x.email for x in Shipment.query.all()])


class Invoice(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120))
    phone = db.Column(db.String(30))


@app.route("/invoices", methods=["GET"])
@login_required
def list_invoices():
    return jsonify([x.email for x in Invoice.query.all()])


class Employee(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120))
    phone = db.Column(db.String(30))


@app.route("/employees", methods=["GET"])
@login_required
def list_employees():
    return jsonify([x.email for x in Employee.query.all()])


class Patient(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120))
    phone = db.Column(db.String(30))


@app.route("/patients", methods=["GET"])
@login_required
def list_patients():
    return jsonify([x.email for x in Patient.query.all()])


class Applicant(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120))
    phone = db.Column(db.String(30))


@app.route("/applicants", methods=["GET"])
@login_required
def list_applicants():
    return jsonify([x.email for x in Applicant.query.all()])


class Subscriber(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120))
    phone = db.Column(db.String(30))


@app.route("/subscribers", methods=["GET"])
@login_required
def list_subscribers():
    return jsonify([x.email for x in Subscriber.query.all()])


class Guest(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120))
    phone = db.Column(db.String(30))


@app.route("/guests", methods=["GET"])
@login_required
def list_guests():
    return jsonify([x.email for x in Guest.query.all()])


class Vendor(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120))
    phone = db.Column(db.String(30))


@app.route("/vendors", methods=["GET"])
@login_required
def list_vendors():
    return jsonify([x.email for x in Vendor.query.all()])


class Driver(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120))
    phone = db.Column(db.String(30))


@app.route("/drivers", methods=["GET"])
@login_required
def list_drivers():
    return jsonify([x.email for x in Driver.query.all()])
