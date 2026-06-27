-- ============================================================
-- CS3723 Database Security Project
-- DLP Policies: Sensitivity labels + role access per column
-- ============================================================

USE healthcare_dlp;

-- ============================================================
-- PATIENTS TABLE
-- ============================================================
INSERT INTO dlp_policies (table_name, column_name, sensitivity_level, allowed_roles, mask_for_roles, mask_pattern) VALUES
('patients', 'patient_id',        'PUBLIC',           'doctor,nurse,receptionist,analyst,admin,super_admin', '',                              'none'),
('patients', 'full_name',         'SENSITIVE',        'doctor,nurse,receptionist,analyst,admin,super_admin', 'analyst',                       'partial_name'),
('patients', 'date_of_birth',     'SENSITIVE',        'doctor,nurse,admin,super_admin',                      '',                              'hidden'),
('patients', 'gender',            'SENSITIVE',        'doctor,nurse,receptionist,admin,super_admin',         '',                              'hidden'),
('patients', 'ssn',               'HIGHLY_SENSITIVE', 'doctor,admin,super_admin',                            'doctor',                        'last4_ssn'),
('patients', 'phone',             'SENSITIVE',        'doctor,nurse,receptionist,admin,super_admin',         '',                              'last3_phone'),
('patients', 'email',             'SENSITIVE',        'doctor,admin,super_admin',                            '',                              'domain_only'),
('patients', 'address',           'SENSITIVE',        'doctor,admin,super_admin',                            '',                              'hidden'),
('patients', 'blood_type',        'SENSITIVE',        'doctor,nurse,admin,super_admin',                      '',                              'hidden'),
('patients', 'emergency_contact', 'SENSITIVE',        'doctor,nurse,receptionist,admin,super_admin',         '',                              'hidden'),
('patients', 'insurance_id',      'HIGHLY_SENSITIVE', 'receptionist,admin,super_admin',                      '',                              'partial_insurance'),
('patients', 'created_at',        'PUBLIC',           'doctor,nurse,receptionist,analyst,admin,super_admin', '',                              'none');

-- ============================================================
-- DOCTORS TABLE
-- ============================================================
INSERT INTO dlp_policies (table_name, column_name, sensitivity_level, allowed_roles, mask_for_roles, mask_pattern) VALUES
('doctors', 'doctor_id',       'PUBLIC',           'doctor,nurse,receptionist,analyst,admin,super_admin', '',       'none'),
('doctors', 'full_name',       'SENSITIVE',        'doctor,nurse,receptionist,analyst,admin,super_admin', '',       'none'),
('doctors', 'specialization',  'PUBLIC',           'doctor,nurse,receptionist,analyst,admin,super_admin', '',       'none'),
('doctors', 'department',      'PUBLIC',           'doctor,nurse,receptionist,analyst,admin,super_admin', '',       'none'),
('doctors', 'phone',           'SENSITIVE',        'admin,super_admin',                                   '',       'hidden'),
('doctors', 'email',           'SENSITIVE',        'admin,super_admin',                                   '',       'hidden'),
('doctors', 'license_number',  'HIGHLY_SENSITIVE', 'admin,super_admin',                                   '',       'hidden'),
('doctors', 'salary',          'HIGHLY_SENSITIVE', 'admin,super_admin',                                   '',       'hidden'),
('doctors', 'hire_date',       'PUBLIC',           'doctor,nurse,receptionist,analyst,admin,super_admin', '',       'none'),
('doctors', 'created_at',      'PUBLIC',           'doctor,nurse,receptionist,analyst,admin,super_admin', '',       'none');

-- ============================================================
-- MEDICAL_RECORDS TABLE
-- ============================================================
INSERT INTO dlp_policies (table_name, column_name, sensitivity_level, allowed_roles, mask_for_roles, mask_pattern) VALUES
('medical_records', 'record_id',       'PUBLIC',           'doctor,nurse,admin,super_admin', '',  'none'),
('medical_records', 'patient_id',      'PUBLIC',           'doctor,nurse,admin,super_admin', '',  'none'),
('medical_records', 'doctor_id',       'PUBLIC',           'doctor,nurse,admin,super_admin', '',  'none'),
('medical_records', 'visit_date',      'SENSITIVE',        'doctor,nurse,admin,super_admin', '',  'hidden'),
('medical_records', 'diagnosis',       'HIGHLY_SENSITIVE', 'doctor,nurse',                   '',  'redacted'),
('medical_records', 'prescription',    'HIGHLY_SENSITIVE', 'doctor,nurse',                   '',  'redacted'),
('medical_records', 'treatment_notes', 'HIGHLY_SENSITIVE', 'doctor,nurse',                   '',  'redacted'),
('medical_records', 'lab_results',     'HIGHLY_SENSITIVE', 'doctor,nurse',                   '',  'redacted'),
('medical_records', 'follow_up_date',  'SENSITIVE',        'doctor,nurse,receptionist,admin,super_admin', '', 'hidden'),
('medical_records', 'created_at',      'PUBLIC',           'doctor,nurse,admin,super_admin', '',  'none');

-- ============================================================
-- APPOINTMENTS TABLE
-- ============================================================
INSERT INTO dlp_policies (table_name, column_name, sensitivity_level, allowed_roles, mask_for_roles, mask_pattern) VALUES
('appointments', 'appointment_id',   'PUBLIC',    'doctor,nurse,receptionist,admin,super_admin', '', 'none'),
('appointments', 'patient_id',       'PUBLIC',    'doctor,nurse,receptionist,admin,super_admin', '', 'none'),
('appointments', 'doctor_id',        'PUBLIC',    'doctor,nurse,receptionist,admin,super_admin', '', 'none'),
('appointments', 'appointment_date', 'SENSITIVE', 'doctor,nurse,receptionist,admin,super_admin', '', 'hidden'),
('appointments', 'status',           'PUBLIC',    'doctor,nurse,receptionist,admin,super_admin', '', 'none'),
('appointments', 'reason',           'SENSITIVE', 'doctor,nurse,admin,super_admin',              '', 'hidden'),
('appointments', 'created_at',       'PUBLIC',    'doctor,nurse,receptionist,admin,super_admin', '', 'none');

-- ============================================================
-- USERS TABLE
-- ============================================================
INSERT INTO dlp_policies (table_name, column_name, sensitivity_level, allowed_roles, mask_for_roles, mask_pattern) VALUES
('users', 'user_id',         'PUBLIC',           'admin,super_admin', '', 'none'),
('users', 'username',        'SENSITIVE',        'admin,super_admin', '', 'hidden'),
('users', 'password_hash',   'HIGHLY_SENSITIVE', '',                  '', 'hidden'),
('users', 'role',            'SENSITIVE',        'admin,super_admin', '', 'hidden'),
('users', 'full_name',       'SENSITIVE',        'admin,super_admin', '', 'hidden'),
('users', 'email',           'SENSITIVE',        'admin,super_admin', '', 'domain_only'),
('users', 'department',      'PUBLIC',           'admin,super_admin', '', 'none'),
('users', 'is_active',       'PUBLIC',           'admin,super_admin', '', 'none'),
('users', 'risk_score',      'PUBLIC',           'admin,super_admin', '', 'none'),
('users', 'last_login',      'PUBLIC',           'admin,super_admin', '', 'none'),
('users', 'last_ip',         'SENSITIVE',        'admin,super_admin', '', 'hidden'),
('users', 'failed_attempts', 'PUBLIC',           'admin,super_admin', '', 'none'),
('users', 'created_at',      'PUBLIC',           'admin,super_admin', '', 'none');
