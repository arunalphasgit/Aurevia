import os
import random
import smtplib
from email.message import EmailMessage
from datetime import datetime
import requests
from twilio.rest import Client
from flask import Blueprint, render_template, request, redirect, url_for, flash, session, jsonify
from werkzeug.security import check_password_hash, generate_password_hash
from ..extensions import db
from ..models import User, Student, Application
from ..utils import (validate_student, apply_student, save_photo, departments, COURSES, GENDERS, log, current_user,
                     safe_next, strong_password)

bp = Blueprint("auth", __name__)


def home_for(user):
    return url_for("admin.dashboard") if user.role == "admin" else url_for("students.dashboard")


def check_robot():
    token = request.form.get("g-recaptcha-response", "")
    secret = os.getenv("RECAPTCHA_SECRET_KEY", "")
    if not token or not secret:
        return False
    try:
        r = requests.post("https://www.google.com/recaptcha/api/siteverify", data={
            "secret": secret,
            "response": token
        }, timeout=10).json()
        return bool(r.get("success"))
    except Exception:
        return False


@bp.post("/send-email-otp")
def send_email_otp():
    email = request.form.get("email", "").strip().lower()
    if not email or "@" not in email:
        return jsonify(ok=False, msg="Valid email address enter pannunga."), 400

    otp = str(random.randint(100000, 999999))
    session["email_otp"] = otp
    session["email_otp_target"] = email
    session["email_verified"] = False

    smtp_user = os.getenv("SMTP_USER")
    smtp_pass = os.getenv("SMTP_PASSWORD")
    if not smtp_user or not smtp_pass:
        print(f"\n[DEMO EMAIL OTP] {email} -> {otp}\n", flush=True)
        return jsonify(ok=True, msg="Email OTP sent! (Terminal check pannunga)")

    try:
        msg = EmailMessage()
        msg["Subject"] = "Your AUREVIA Verification Code"
        msg["From"] = smtp_user
        msg["To"] = email
        msg.set_content(f"Your AUREVIA verification OTP is: {otp}\nDo not share this code with anyone.")
        with smtplib.SMTP("smtp.gmail.com", 587, timeout=15) as s:
            s.starttls()
            s.login(smtp_user, smtp_pass)
            s.send_message(msg)
        return jsonify(ok=True, msg="An OTP has been sent to your email.!")
    except Exception as ex:
        print(f"Email OTP error: {ex}", flush=True)
        return jsonify(ok=False, msg="Could not send email. Check Gmail App Password."), 500


@bp.post("/send-phone-otp")
def send_phone_otp():
    phone = request.form.get("phone", "").strip().replace(" ", "").replace("-", "")
    if len(phone) < 10:
        return jsonify(ok=False, msg="Please enter a valid phone number."), 400
    if not phone.startswith("+"):
        phone = "+91" + phone

    otp = str(random.randint(100000, 999999))
    session["phone_otp"] = otp
    session["phone_otp_target"] = phone
    session["phone_verified"] = False

    sid = os.getenv("TWILIO_SID")
    token = os.getenv("TWILIO_AUTH_TOKEN")
    from_phone = os.getenv("TWILIO_PHONE")
    if not sid or not token or not from_phone:
        print(f"\n[DEMO PHONE OTP] {phone} -> {otp}\n", flush=True)
        return jsonify(ok=True, msg="Phone OTP sent! ( Check Terminal  )")

    try:
        client = Client(sid, token)
        client.messages.create(
            body="sms_appointment_reminders",
            from_=from_phone,
            to=phone
        )
        print(f"\n[PHONE OTP] {phone} -> {otp}\n", flush=True)
        return jsonify(ok=True, msg="OTP sent to your phone number via SMS!")
    except Exception as ex:
        print(f"Phone OTP error: {ex}", flush=True)
        return jsonify(ok=False, msg=f"SMS Error: {ex}"), 500


@bp.post("/verify-otp")
def verify_otp():
    channel = request.form.get("channel")
    user_otp = request.form.get("otp", "").strip()

    if channel == "email" and user_otp and user_otp == session.get("email_otp"):
        session["email_verified"] = True
        return jsonify(ok=True, msg="Email Verified!")
    if channel == "phone" and user_otp and user_otp == session.get("phone_otp"):
        session["phone_verified"] = True
        return jsonify(ok=True, msg="Phone Verified!")
    return jsonify(ok=False, msg="Invalid OTP! Please check and try again."), 400


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(home_for(current_user()))
    role = request.form.get("role", request.args.get("role", "student"))
    if request.method == "POST":
        ident = request.form.get("identifier", "").strip().lower()
        user = User.query.filter((User.email == ident) | (User.username == ident)).first()
        if user and user.role == role and check_password_hash(user.password_hash, request.form.get("password", "")):
            session.clear()
            session["uid"] = user.id
            session.permanent = True
            log(f"{user.role.title()} signed in", user.id)
            flash(f"Welcome back, {user.student.full_name.split()[0] if user.student else 'Admin'}!", "success")
            return redirect(safe_next(request.args.get("next")) or home_for(user))
        flash("Incorrect details for this account type. Check your email/registration number, password and selected role.", "danger")
    return render_template("login.html", role=role)


@bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user():
        return redirect(home_for(current_user()))
    v, e = {}, {}
    if request.method == "POST":
        v = request.form
        e, c = validate_student(v)
        photo, perr = save_photo(request.files.get("profile_photo"))
        if perr:
            e["profile_photo"] = perr

        if not check_robot():
            e["recaptcha"] = "Please tick 'I'm not a robot'."

        email_val = v.get("email", "").strip().lower()
        if not (session.get("email_verified") and session.get("email_otp_target") == email_val):
            e["email"] = "Please verify your email address with OTP."

        phone_val = v.get("phone", "").strip().replace(" ", "").replace("-", "")
        if phone_val and not phone_val.startswith("+"):
            phone_val = "+91" + phone_val
        if not (session.get("phone_verified") and session.get("phone_otp_target") == phone_val):
            e["phone"] = "Please verify your phone number with OTP."

        if not e:
            user = User(username=c["register_number"].lower(), email=c["email"], role="student",
                        password_hash=generate_password_hash(c["password"]))
            s = Student(user=user, profile_photo=photo)
            apply_student(s, c)
            s.application = Application(status="Pending")
            db.session.add(s)
            db.session.commit()
            log("Student registered", user.id)
            session.clear()
            session["uid"] = user.id
            flash("Registration successful! Your application is now Pending review.", "success")
            return redirect(url_for("students.dashboard"))
        flash("Please fix the highlighted fields.", "danger")
    return render_template("register.html", v=v, e=e, departments=departments(), courses=COURSES, genders=GENDERS)


@bp.route("/logout", methods=["POST", "GET"])
def logout():
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("main.home"))


@bp.route("/forgot-password", methods=["GET", "POST"])
def forgot():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        dob = request.form.get("date_of_birth", "")
        pw, pw2 = request.form.get("password", ""), request.form.get("confirm_password", "")
        user = User.query.filter_by(email=email, role="student").first()
        ok = user and user.student and user.student.date_of_birth.strftime("%Y-%m-%d") == dob
        if not ok:
            flash("We couldn't verify those details. Check your email and date of birth.", "danger")
        elif not strong_password(pw) or pw != pw2:
            flash("Passwords must match and have 8+ characters with letters and numbers.", "danger")
        else:
            user.password_hash = generate_password_hash(pw)
            db.session.commit()
            log("Password reset", user.id)
            flash("Password updated. You can sign in now.", "success")
            return redirect(url_for("auth.login"))
    return render_template("forgot.html")