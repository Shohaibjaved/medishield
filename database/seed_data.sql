-- ============================================================
-- CS3723 Database Security Project
-- Seed Data: Patients, Doctors, Medical Records, Appointments
-- NOTE: Users are inserted by setup_db.py (bcrypt hashing)
-- ============================================================

USE healthcare_dlp;

-- ------------------------------------------------------------
-- Doctors (5 doctors, different departments)
-- ------------------------------------------------------------
INSERT INTO doctors (full_name, specialization, department, phone, email, license_number, salary, hire_date) VALUES
('Dr. Ahmad Raza',     'Cardiology',       'Cardiology',       '0300-1111111', 'ahmad.raza@hospital.pk',     'LIC-10001', 250000.00, '2018-03-15'),
('Dr. Sara Khan',      'Oncology',         'Oncology',         '0300-2222222', 'sara.khan@hospital.pk',      'LIC-10002', 280000.00, '2019-07-01'),
('Dr. Usman Ali',      'Neurology',        'Neurology',        '0300-3333333', 'usman.ali@hospital.pk',      'LIC-10003', 260000.00, '2017-01-20'),
('Dr. Fatima Malik',   'Pediatrics',       'Pediatrics',       '0300-4444444', 'fatima.malik@hospital.pk',   'LIC-10004', 240000.00, '2020-09-10'),
('Dr. Hassan Sheikh',  'General Medicine', 'General Medicine', '0300-5555555', 'hassan.sheikh@hospital.pk',  'LIC-10005', 220000.00, '2016-05-25');

-- ------------------------------------------------------------
-- Patients (15 patients)
-- ------------------------------------------------------------
INSERT INTO patients (full_name, date_of_birth, gender, ssn, phone, email, address, blood_type, emergency_contact, insurance_id) VALUES
('Ali Hassan',        '1985-04-12', 'Male',   '35201-1234567-1', '0311-1000001', 'ali.hassan@gmail.com',        'House 5, Street 3, Islamabad',    'A+',  'Zara Hassan - 0311-9000001',   'INS-001-AH'),
('Ayesha Noor',       '1992-08-25', 'Female', '35201-2345678-2', '0311-1000002', 'ayesha.noor@gmail.com',       'House 12, Block D, Lahore',       'B+',  'Tariq Noor - 0311-9000002',    'INS-002-AN'),
('Bilal Ahmed',       '1978-11-03', 'Male',   '35201-3456789-3', '0311-1000003', 'bilal.ahmed@gmail.com',       'Flat 3, Gulshan, Karachi',        'O+',  'Sana Ahmed - 0311-9000003',    'INS-003-BA'),
('Sana Malik',        '1995-02-17', 'Female', '35201-4567890-4', '0311-1000004', 'sana.malik@gmail.com',        'House 7, F-10, Islamabad',        'AB-', 'Kamran Malik - 0311-9000004',  'INS-004-SM'),
('Kamran Sheikh',     '1970-06-30', 'Male',   '35201-5678901-5', '0311-1000005', 'kamran.sheikh@gmail.com',     'Plot 9, DHA Phase 2, Lahore',     'A-',  'Nadia Sheikh - 0311-9000005',  'INS-005-KS'),
('Nadia Hussain',     '1988-09-14', 'Female', '35201-6789012-6', '0311-1000006', 'nadia.hussain@gmail.com',     'House 21, Saddar, Peshawar',      'B-',  'Imran Hussain - 0311-9000006', 'INS-006-NH'),
('Imran Qureshi',     '1982-03-05', 'Male',   '35201-7890123-7', '0311-1000007', 'imran.qureshi@gmail.com',     'Flat 8, Block A, Rawalpindi',     'O-',  'Hira Qureshi - 0311-9000007',  'INS-007-IQ'),
('Hira Baig',         '1999-12-22', 'Female', '35201-8901234-8', '0311-1000008', 'hira.baig@gmail.com',         'House 3, Model Town, Lahore',     'A+',  'Asad Baig - 0311-9000008',     'INS-008-HB'),
('Asad Farooq',       '1965-07-08', 'Male',   '35201-9012345-9', '0311-1000009', 'asad.farooq@gmail.com',       'House 44, G-9, Islamabad',        'AB+', 'Mehwish Farooq - 0311-9000009','INS-009-AF'),
('Mehwish Tariq',     '1990-01-19', 'Female', '35201-0123456-0', '0311-1000010', 'mehwish.tariq@gmail.com',     'Flat 15, Clifton, Karachi',       'B+',  'Umar Tariq - 0311-9000010',    'INS-010-MT'),
('Umar Iqbal',        '1975-05-27', 'Male',   '35202-1234567-1', '0311-1000011', 'umar.iqbal@gmail.com',        'House 6, Hayatabad, Peshawar',    'O+',  'Saima Iqbal - 0311-9000011',   'INS-011-UI'),
('Saima Riaz',        '1993-10-11', 'Female', '35202-2345678-2', '0311-1000012', 'saima.riaz@gmail.com',        'House 9, Bahria Town, Rawalpindi', 'A-', 'Rizwan Riaz - 0311-9000012',   'INS-012-SR'),
('Rizwan Chaudhry',   '1968-04-04', 'Male',   '35202-3456789-3', '0311-1000013', 'rizwan.chaudhry@gmail.com',   'Plot 33, DHA Phase 5, Karachi',   'B+',  'Amna Chaudhry - 0311-9000013', 'INS-013-RC'),
('Amna Siddiqui',     '1987-08-16', 'Female', '35202-4567890-4', '0311-1000014', 'amna.siddiqui@gmail.com',     'House 18, G-11, Islamabad',       'AB+', 'Zain Siddiqui - 0311-9000014', 'INS-014-AS'),
('Zain Butt',         '2001-03-30', 'Male',   '35202-5678901-5', '0311-1000015', 'zain.butt@gmail.com',         'House 2, Johar Town, Lahore',     'O-',  'Rabia Butt - 0311-9000015',    'INS-015-ZB');

-- ------------------------------------------------------------
-- Medical Records
-- ------------------------------------------------------------
INSERT INTO medical_records (patient_id, doctor_id, visit_date, diagnosis, prescription, treatment_notes, lab_results, follow_up_date) VALUES
(1,  1, '2026-05-10', 'Hypertension Stage 2',        'Amlodipine 5mg daily, Lisinopril 10mg daily',     'Patient reports persistent headaches and dizziness. BP: 160/100.',         'CBC Normal, Lipid Panel: High LDL', '2026-06-10'),
(2,  2, '2026-05-12', 'Breast Cancer Stage 1',        'Tamoxifen 20mg daily',                            'Patient referred for mammography. Lump detected in left breast.',           'Biopsy: Malignant cells confirmed',  '2026-06-12'),
(3,  1, '2026-05-15', 'Coronary Artery Disease',      'Aspirin 75mg, Atorvastatin 40mg, Metoprolol 50mg','Chest pain on exertion. ECG shows ST depression. Angiography recommended.','ECG: ST Depression, Troponin Elevated','2026-06-01'),
(4,  3, '2026-05-18', 'Migraine with Aura',           'Sumatriptan 50mg as needed, Propranolol 40mg',    'Recurrent headaches with visual disturbances. MRI brain ordered.',          'MRI Brain: No structural abnormality','2026-06-18'),
(5,  1, '2026-05-20', 'Atrial Fibrillation',          'Warfarin 5mg, Digoxin 0.25mg',                    'Irregular heartbeat. Holter monitor for 24 hours.',                        'Holter: AF confirmed, HR 110 bpm',   '2026-06-05'),
(6,  2, '2026-05-22', 'Lymphoma Stage 2',             'CHOP Chemotherapy protocol initiated',            'Swollen lymph nodes in neck and armpits. CT scan done.',                   'CT Scan: Multiple enlarged nodes',   '2026-06-22'),
(7,  3, '2026-05-25', 'Epilepsy - Generalized',       'Sodium Valproate 500mg twice daily',              'Seizure episodes twice weekly. EEG performed.',                            'EEG: Generalized spike-wave pattern','2026-06-25'),
(8,  4, '2026-05-28', 'Asthma - Moderate Persistent', 'Salbutamol inhaler, Budesonide inhaler',          'Frequent wheezing and shortness of breath. Spirometry done.',              'Spirometry: FEV1 65% predicted',     '2026-06-28'),
(9,  1, '2026-06-01', 'Heart Failure - Class II',     'Furosemide 40mg, Carvedilol 6.25mg',              'Fatigue and ankle swelling. Echocardiography performed.',                  'Echo: EF 40%, Dilated LV',           '2026-06-15'),
(10, 5, '2026-06-03', 'Type 2 Diabetes',              'Metformin 500mg twice daily, Insulin Glargine',   'HbA1c elevated. Dietary counseling provided.',                             'HbA1c: 9.2%, FBS: 220 mg/dL',       '2026-07-03'),
(11, 5, '2026-06-05', 'Hypertension Stage 1',         'Losartan 50mg daily',                             'BP controlled on medication. Continue current regimen.',                   'CBC Normal, Renal Function Normal',  '2026-07-05'),
(12, 4, '2026-06-07', 'Pneumonia - Community Acquired','Amoxicillin-Clavulanate 625mg 3x daily',          'Fever, cough, productive sputum. Chest X-ray taken.',                      'CXR: Right lower lobe consolidation','2026-06-21'),
(13, 5, '2026-06-09', 'GERD - Gastroesophageal Reflux','Omeprazole 20mg daily, Antacid PRN',              'Heartburn and acid reflux after meals. Endoscopy recommended.',            'Endoscopy: Mild esophagitis',        '2026-07-09'),
(14, 3, '2026-06-10', 'Alzheimers Disease - Early',   'Donepezil 5mg daily',                             'Memory impairment noted. MMSE score 22/30. Family counseling done.',       'MRI: Cortical atrophy noted',        '2026-07-10'),
(15, 4, '2026-06-11', 'Tonsillitis - Acute',          'Amoxicillin 500mg 3x daily for 7 days',           'Sore throat, fever 38.5C, swollen tonsils with exudate.',                  'Throat Swab: Group A Streptococcus', '2026-06-18');

-- ------------------------------------------------------------
-- Appointments
-- ------------------------------------------------------------
INSERT INTO appointments (patient_id, doctor_id, appointment_date, status, reason) VALUES
(1,  1, '2026-06-10 09:00:00', 'Scheduled',  'BP follow-up'),
(2,  2, '2026-06-12 10:00:00', 'Scheduled',  'Oncology review'),
(3,  1, '2026-06-01 11:00:00', 'Completed',  'Angiography discussion'),
(4,  3, '2026-06-18 09:30:00', 'Scheduled',  'Migraine follow-up'),
(5,  1, '2026-06-05 14:00:00', 'Completed',  'Holter results review'),
(6,  2, '2026-06-22 11:00:00', 'Scheduled',  'Chemotherapy session'),
(7,  3, '2026-06-25 10:30:00', 'Scheduled',  'EEG review'),
(8,  4, '2026-06-28 09:00:00', 'Scheduled',  'Asthma checkup'),
(9,  1, '2026-06-15 15:00:00', 'Scheduled',  'Heart failure review'),
(10, 5, '2026-07-03 08:30:00', 'Scheduled',  'Diabetes management'),
(11, 5, '2026-07-05 09:00:00', 'Scheduled',  'Hypertension review'),
(12, 4, '2026-06-21 10:00:00', 'Scheduled',  'Post-pneumonia checkup'),
(13, 5, '2026-07-09 11:00:00', 'Scheduled',  'GERD follow-up'),
(14, 3, '2026-07-10 14:00:00', 'Scheduled',  'Neurology review'),
(15, 4, '2026-06-18 08:00:00', 'Scheduled',  'Tonsillitis follow-up');
