from flask import Flask, redirect, url_for
from flask_login import LoginManager
from flask_bcrypt import Bcrypt
from flask_wtf import CSRFProtect
from config import Config
from models import User

app = Flask(__name__)
app.secret_key = Config.SECRET_KEY

bcrypt = Bcrypt(app)
app.extensions['bcrypt'] = bcrypt

csrf = CSRFProtect(app)

login_manager = LoginManager(app)
login_manager.login_view = 'auth.login'
login_manager.login_message = 'Please log in to access this page.'
login_manager.login_message_category = 'warning'


@login_manager.user_loader
def load_user(user_id):
    return User.get_by_id(int(user_id))


# Register blueprints
from routes.auth  import auth_bp
from routes.query import query_bp
from routes.admin import admin_bp

app.register_blueprint(auth_bp)
app.register_blueprint(query_bp)
app.register_blueprint(admin_bp)


@app.template_filter('unique')
def unique_filter(iterable):
    return list(dict.fromkeys(iterable))


@app.route('/')
def index():
    return redirect(url_for('query.query_page'))


if __name__ == '__main__':
    app.run(debug=True)
