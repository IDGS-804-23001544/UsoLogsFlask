from flask import Blueprint, render_template, redirect, url_for, request, flash, current_app
from werkzeug.security import generate_password_hash, check_password_hash
from flask_security.utils import login_user, logout_user
from .models import User
from . import db, user_datastore

auth = Blueprint('auth', __name__, url_prefix='/security')

@auth.route('/login')
def login():
    return render_template('login.html')

@auth.route('/login', methods=['POST'])
def login_post():
    email = request.form.get('email')
    password = request.form.get('password')

    user = User.query.filter_by(email=email).first()

    if not user or not check_password_hash(user.password, password):
        current_app.logger.warning(f" Intento fallido de login: {email}")
        flash('El email y/o contraseña son incorrectos')
        return redirect(url_for('auth.login'))

    login_user(user)
    current_app.logger.info(f"Login exitoso: {user.email}")

    return redirect(url_for('main.profile'))

@auth.route('/register')
def register():
    return render_template('register.html')

@auth.route('/register', methods=['POST'])
def register_post():
    email = request.form.get('email')
    name = request.form.get('name')
    password = request.form.get('password')

    user = User.query.filter_by(email=email).first()

    if user:
        flash('Este correo electrónico ya existe')
        return redirect(url_for('auth.register'))

    new_user = user_datastore.create_user(
        name=name,
        email=email,
        password=generate_password_hash(password, method='pbkdf2:sha256')
    )

    db.session.commit()

    current_app.logger.info(f"🆕 Nuevo usuario registrado: {email}")

    return redirect(url_for('auth.login'))

@auth.route('/logout')
def logout():
    logout_user()
    current_app.logger.info("🔒 Usuario cerró sesión")
    return redirect(url_for('main.index'))