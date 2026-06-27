"""
Run this script ONCE to set up the entire database.
Usage: python database/setup_db.py
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pymysql
from flask_bcrypt import Bcrypt
from flask import Flask
from config import Config

app = Flask(__name__)
bcrypt = Bcrypt(app)

def get_connection(with_db=True):
    return pymysql.connect(
        host=Config.DB_HOST,
        port=Config.DB_PORT,
        user=Config.DB_USER,
        password=Config.DB_PASSWORD,
        database=Config.DB_NAME if with_db else None,
        charset='utf8mb4',
        cursorclass=pymysql.cursors.DictCursor
    )

def run_sql_file(conn, filepath):
    with open(filepath, 'r', encoding='utf-8') as f:
        sql = f.read()
    statements = [s.strip() for s in sql.split(';') if s.strip()]
    with conn.cursor() as cursor:
        for statement in statements:
            try:
                cursor.execute(statement)
            except Exception as e:
                print(f"  Warning: {e}")
    conn.commit()

def create_users(conn):
    users = [
        ('dr.ahmad',       'Password123', 'doctor',        'Dr. Ahmad Raza',    'ahmad.raza@hospital.pk',    'Cardiology',       1),
        ('dr.sara',        'Password123', 'doctor',        'Dr. Sara Khan',     'sara.khan@hospital.pk',     'Oncology',         2),
        ('nurse.aisha',    'Password123', 'nurse',         'Aisha Siddiqui',    'aisha.nurse@hospital.pk',   'Cardiology',       None),
        ('receptionist.bilal','Password123','receptionist','Bilal Mehmood',     'bilal.recep@hospital.pk',   'Front Desk',       None),
        ('analyst.zara',   'Password123', 'analyst',       'Zara Ansari',       'zara.analyst@hospital.pk',  'Research',         None),
        ('admin.tariq',    'Password123', 'admin',         'Tariq Jamil',       'tariq.admin@hospital.pk',   'IT',               None),
        ('superadmin',     'Password123', 'super_admin',   'Super Admin',       'superadmin@hospital.pk',    'IT Security',      None),
    ]

    with conn.cursor() as cursor:
        for username, password, role, full_name, email, department, doctor_id in users:
            hashed = bcrypt.generate_password_hash(password).decode('utf-8')
            cursor.execute("""
                INSERT INTO users (username, password_hash, role, full_name, email, department, doctor_id)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
            """, (username, hashed, role, full_name, email, department, doctor_id))
    conn.commit()

def create_baselines(conn):
    with conn.cursor() as cursor:
        cursor.execute("SELECT user_id, department FROM users")
        users = cursor.fetchall()
        for user in users:
            cursor.execute("""
                INSERT INTO user_behavior_baseline
                (user_id, avg_queries_per_day, typical_login_start, typical_login_end, usual_ip, usual_department)
                VALUES (%s, %s, %s, %s, %s, %s)
            """, (user['user_id'], 15, '08:00:00', '18:00:00', '127.0.0.1', user['department']))
    conn.commit()

def migrate_existing_schema(conn):
    with conn.cursor() as cursor:
        cursor.execute("SHOW COLUMNS FROM audit_logs LIKE 'prev_log_hash'")
        if cursor.fetchone() is None:
            cursor.execute("ALTER TABLE audit_logs ADD COLUMN prev_log_hash CHAR(64)")
        cursor.execute("SHOW COLUMNS FROM audit_logs LIKE 'log_hash'")
        if cursor.fetchone() is None:
            cursor.execute("ALTER TABLE audit_logs ADD COLUMN log_hash CHAR(64)")
    conn.commit()

def main():
    print("Setting up Healthcare DLP Database...")

    print("1. Creating database...")
    conn = get_connection(with_db=False)
    with conn.cursor() as cursor:
        cursor.execute("CREATE DATABASE IF NOT EXISTS healthcare_dlp")
    conn.close()
    print("   Done.")

    conn = get_connection(with_db=True)

    base = os.path.dirname(os.path.abspath(__file__))

    print("2. Creating tables...")
    run_sql_file(conn, os.path.join(base, 'schema.sql'))
    migrate_existing_schema(conn)
    print("   Done.")

    print("3. Inserting seed data...")
    run_sql_file(conn, os.path.join(base, 'seed_data.sql'))
    print("   Done.")

    print("4. Inserting DLP policies...")
    run_sql_file(conn, os.path.join(base, 'policies.sql'))
    print("   Done.")

    print("5. Creating users with hashed passwords...")
    create_users(conn)
    print("   Done.")

    print("6. Creating behavior baselines...")
    create_baselines(conn)
    print("   Done.")

    conn.close()
    print("\nDatabase setup complete!")
    print("\nTest credentials (all passwords: Password123):")
    print("  dr.ahmad           - doctor (Cardiology)")
    print("  dr.sara            - doctor (Oncology)")
    print("  nurse.aisha        - nurse")
    print("  receptionist.bilal - receptionist")
    print("  analyst.zara       - analyst")
    print("  admin.tariq        - admin")
    print("  superadmin         - super_admin")

if __name__ == '__main__':
    main()
