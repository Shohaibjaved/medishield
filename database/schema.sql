-- ============================================================
-- CS3723 Database Security Project
-- DLP System for Healthcare Database
-- Schema: All Tables
-- ============================================================

CREATE DATABASE IF NOT EXISTS healthcare_dlp;
USE healthcare_dlp;

-- ------------------------------------------------------------
-- Table 1: patients
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS patients (
    patient_id       INT AUTO_INCREMENT PRIMARY KEY,
    full_name        VARCHAR(100) NOT NULL,
    date_of_birth    DATE NOT NULL,
    gender           ENUM('Male', 'Female', 'Other') NOT NULL,
    ssn              VARCHAR(20) NOT NULL UNIQUE,
    phone            VARCHAR(15),
    email            VARCHAR(100),
    address          TEXT,
    blood_type       VARCHAR(5),
    emergency_contact VARCHAR(100),
    insurance_id     VARCHAR(50),
    created_at       TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- ------------------------------------------------------------
-- Table 2: doctors
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS doctors (
    doctor_id        INT AUTO_INCREMENT PRIMARY KEY,
    full_name        VARCHAR(100) NOT NULL,
    specialization   VARCHAR(100) NOT NULL,
    department       VARCHAR(100) NOT NULL,
    phone            VARCHAR(15),
    email            VARCHAR(100),
    license_number   VARCHAR(50) NOT NULL UNIQUE,
    salary           DECIMAL(10,2),
    hire_date        DATE,
    created_at       TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- ------------------------------------------------------------
-- Table 3: medical_records
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS medical_records (
    record_id        INT AUTO_INCREMENT PRIMARY KEY,
    patient_id       INT NOT NULL,
    doctor_id        INT NOT NULL,
    visit_date       DATE NOT NULL,
    diagnosis        TEXT,
    prescription     TEXT,
    treatment_notes  TEXT,
    lab_results      TEXT,
    follow_up_date   DATE,
    created_at       TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (patient_id) REFERENCES patients(patient_id),
    FOREIGN KEY (doctor_id)  REFERENCES doctors(doctor_id)
);

-- ------------------------------------------------------------
-- Table 4: appointments
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS appointments (
    appointment_id   INT AUTO_INCREMENT PRIMARY KEY,
    patient_id       INT NOT NULL,
    doctor_id        INT NOT NULL,
    appointment_date DATETIME NOT NULL,
    status           ENUM('Scheduled', 'Completed', 'Cancelled') DEFAULT 'Scheduled',
    reason           VARCHAR(200),
    created_at       TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (patient_id) REFERENCES patients(patient_id),
    FOREIGN KEY (doctor_id)  REFERENCES doctors(doctor_id)
);

-- ------------------------------------------------------------
-- Table 5: users
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    user_id          INT AUTO_INCREMENT PRIMARY KEY,
    username         VARCHAR(50) NOT NULL UNIQUE,
    password_hash    VARCHAR(255) NOT NULL,
    role             ENUM('doctor','nurse','receptionist','analyst','admin','super_admin') NOT NULL,
    full_name        VARCHAR(100) NOT NULL,
    email            VARCHAR(100),
    department       VARCHAR(100),
    doctor_id        INT DEFAULT NULL,
    is_active        BOOLEAN DEFAULT TRUE,
    risk_score       INT DEFAULT 0,
    last_login       TIMESTAMP NULL,
    last_ip          VARCHAR(50),
    failed_attempts  INT DEFAULT 0,
    created_at       TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (doctor_id) REFERENCES doctors(doctor_id)
);

-- ------------------------------------------------------------
-- Table 6: dlp_policies
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS dlp_policies (
    policy_id         INT AUTO_INCREMENT PRIMARY KEY,
    table_name        VARCHAR(100) NOT NULL,
    column_name       VARCHAR(100) NOT NULL,
    sensitivity_level ENUM('PUBLIC','SENSITIVE','HIGHLY_SENSITIVE') NOT NULL,
    allowed_roles     VARCHAR(255) NOT NULL,
    mask_for_roles    VARCHAR(255) DEFAULT '',
    mask_pattern      VARCHAR(100) DEFAULT 'hidden',
    created_at        TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY unique_policy (table_name, column_name)
);

-- ------------------------------------------------------------
-- Table 7: audit_logs
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_logs (
    log_id            INT AUTO_INCREMENT PRIMARY KEY,
    timestamp         DATETIME DEFAULT CURRENT_TIMESTAMP,
    user_id           INT,
    username          VARCHAR(50),
    role              VARCHAR(50),
    ip_address        VARCHAR(50),
    raw_query         TEXT,
    action            ENUM('ALLOWED','BLOCKED','MASKED') NOT NULL,
    block_reason      VARCHAR(255),
    attack_type       VARCHAR(100),
    tables_accessed   VARCHAR(255),
    columns_accessed  TEXT,
    rows_returned     INT DEFAULT 0,
    masked_columns    VARCHAR(255),
    prev_log_hash     CHAR(64),
    log_hash          CHAR(64)
);

-- ------------------------------------------------------------
-- Table 8: alerts
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS alerts (
    alert_id          INT AUTO_INCREMENT PRIMARY KEY,
    timestamp         DATETIME DEFAULT CURRENT_TIMESTAMP,
    user_id           INT,
    username          VARCHAR(50),
    alert_type        ENUM('SQL_INJECTION','BULK_EXFILTRATION','UNAUTHORIZED_ACCESS',
                           'ANOMALOUS_BEHAVIOR','AFTER_HOURS','UNKNOWN_IP',
                           'QUERY_FLOOD','CREDENTIAL_ABUSE') NOT NULL,
    severity          ENUM('LOW','MEDIUM','HIGH','CRITICAL') NOT NULL,
    description       TEXT,
    query_ref         INT,
    is_resolved       BOOLEAN DEFAULT FALSE,
    resolved_by       VARCHAR(50),
    resolved_at       TIMESTAMP NULL,
    FOREIGN KEY (query_ref) REFERENCES audit_logs(log_id)
);

-- ------------------------------------------------------------
-- Table 9: user_behavior_baseline
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS user_behavior_baseline (
    baseline_id           INT AUTO_INCREMENT PRIMARY KEY,
    user_id               INT NOT NULL UNIQUE,
    avg_queries_per_day   FLOAT DEFAULT 10,
    typical_login_start   TIME DEFAULT '08:00:00',
    typical_login_end     TIME DEFAULT '18:00:00',
    usual_ip              VARCHAR(50),
    usual_tables          TEXT,
    usual_department      VARCHAR(100),
    last_updated          TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(user_id)
);
