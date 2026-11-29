# NETWORKWALKS-B084-WK4-LIVE-PROJECT

This is a penetration testing report for the MediRoza application. I was tasked with testing this domain and documenting the findings. More vulnerabilities are still being tested and will be added as the assessment moves forward.

# 🛡️ Vulnerability Disclosure & Penetration Testing Assessment Report

**Target Application:** MediRoza General Hospital (`medirozahospital.com`)  
**Assessment Type:** Authorized Web Application Penetration Test / Vulnerability Disclosure Program (VDP) Lab

| 📋 Engagement Metadata | Details |
| :--- | :--- |
| **Security Researcher** | Suryansh Gupta |
| **Program / Batch** | B084 — Networkwalks Cybersecurity Internship (Week 04) |
| **Assessment Date** | 29 November 2026 |
| **Target Scope** | `*.medirozahospital.com` (Authorized Lab & Deployed VDP Environment) |
| **Authorization Status** | Full Written & Lab Scope Permission Secured ✅ |
| **Assessment Status** | Active — Initial Exploitation Complete; Staff Portal & Deep Enumeration Ongoing |

---

## 1. ⚖️ Scope & Authorization Disclaimer

This assessment was performed only under clear authorization inside the Networkwalks VDP lab environment for `medirozahospital.com`. All reconnaissance, SQL injection testing, backup extraction, and hash cracking was done purely to identify and document security issues so they can be fixed. **Do not use any of the payloads or techniques shown here against systems you are not authorized to test.**

---

## 2. 📊 Executive Summary

During Week 4 of testing against **MediRoza General Hospital (`medirozahospital.com`)**, I identified four vulnerabilities ranging from Medium to Critical severity across the main site, patient portal, and related subdomains.

The most serious finding is an **Authentication Bypass via SQL Injection** on the patient login page (`/patient/login.php`). When combined with the exposed SQL backup in `/old/` (found through `robots.txt`), an unauthenticated attacker can take over patient accounts, download pathology reports, and extract a full database dump containing **30 staff records (including national IDs and salaries)** plus **10 shareholder records**. On top of that, the three pathology PDFs I downloaded used very weak passwords (`123456`, `password`, `!@#$%^&`) that were easily cracked offline, exposing confidential patient health information.

![Vulnerability Chain](vdp_chain_v2.png)

### Summary of Identified Vulnerabilities

| ID | Vulnerability Title | Affected Endpoint / Asset | Severity | CVSS v3.1 (Est.) | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **VULN-01** | Authentication Bypass via SQL Injection & Verbose SQL Error Disclosure | `https://medirozahospital.com/patient/login.php` | 🔴 **Critical** | `9.8` | Verified / PoC |
| **VULN-02** | Sensitive Information Disclosure via Unprotected SQL Backup in `/old/` | `https://medirozahospital.com/old/` (via `robots.txt`) | 🔴 **Critical** | `9.1` | Verified / PoC |
| **VULN-03** | Weak PDF Encryption Passwords Allowing Offline PHI Exposure | `https://medirozahospital.com/patient/portal.php` | 🟠 **High** | `7.5` | Verified / Cracked |
| **VULN-04** | Cleartext Credential Transmission (HTTP Without TLS) on Cardiac Portal | `http://heartpatient.medirozahospital.com/login.php` | 🟡 **Medium** | `6.5` | Verified |

---

## 3. 🔬 Detailed Technical Findings

---

### [VULN-01] Authentication Bypass via SQL Injection & Verbose MySQL Error Leakage
* **Severity:** 🔴 **Critical**
* **Affected Endpoint:** `https://medirozahospital.com/patient/login.php`
* **Vulnerable Parameter:** `username` (POST)

#### Description & Root Cause Analysis
The patient login endpoint builds SQL queries by directly inserting unsanitized user input from the `username` field.

1. Boolean payloads such as `' OR 1=1 --` or `admin' OR 1=1 --` cause an unhandled PHP `mysqli_query()` syntax error to appear in the browser. This confirms a MySQL backend and shows that the query is being constructed insecurely. These multi-row payloads do not actually log the user in because the application expects a single user record (and may also filter common `OR 1=1` patterns).
2. Using a simple comment payload `admin' --` cleanly closes the query right after the username match. This skips the password check completely and returns a valid user session.

#### Steps to Reproduce
1. Go to `https://medirozahospital.com/patient/login.php`.
2. Enter these values in the login form:
   * **Username:** `admin' --`
   * **Password:** `anything`
3. Click **Sign in**.
4. You are immediately logged into `https://medirozahospital.com/patient/portal.php` and can access the patient pathology reports.

#### Evidence

**Verbose MySQL Error Disclosure (`' OR 1=1 --`):**

![SQL Syntax Error Leakage](sqlsyntaxleaking.png)

**Successful Authentication Bypass into Patient Portal (`admin' --`):**

![Patient Portal Access via SQLi](sqlivulntopdf.png)

#### Business & Security Impact
An attacker with no credentials can bypass the patient portal login and gain access to sensitive laboratory records and personal medical data.

#### Remediation
* Stop building queries with string concatenation. Switch to parameterized queries (prepared statements) using `mysqli_prepare()` or PDO.
* Turn off verbose PHP/MySQL error display in production (`display_errors = Off` in `php.ini`) and log errors securely on the server side instead.

---

### [VULN-02] Sensitive Information Disclosure via `robots.txt` & Exposed SQL Backup (`/old/`)
* **Severity:** 🔴 **Critical**
* **Affected Endpoints:** `https://medirozahospital.com/robots.txt` → `https://medirozahospital.com/old/`

#### Description & Root Cause Analysis
While doing passive recon I checked `robots.txt` and found three disallowed paths: `/patient/`, `/staff/`, and `/old/`. The site was relying on robots.txt for security instead of proper access controls. Opening `/old/` revealed a raw SQL database backup containing full `INSERT` statements for the `staff` and `shareholders` tables.

#### Evidence (`robots.txt`)

![robots.txt Enumeration](robots.png)

#### Extracted Sensitive Data (Proof of Concept)

**1. `staff` Table Dump (30 Employees — PII, National IDs, Contact Details & Salaries in ZAR):**
```sql
LOCK TABLES `staff` WRITE;
INSERT INTO `staff` `idfull_namejob_titledepartmentemailphonenational_idmonthly_salary_zardate_joined`) VALUES
(1,'Dr. Rajesh Naidoo','Chief Pathologist','Diagnostics Lab','r.naidoo@medirozahospital.com','+27 82 101 2007','85021013011081',138000,'2009-03-16'),
(2,'Sarah Botha','Chief Financial Officer','Finance','s.botha@medirozahospital.com','+27 82 102 2014','85031023022082',152000,'2011-07-01'),
(3,'Dr. Johan van der Merwe','Medical Director','Management','j.merwe@medirozahospital.com','+27 82 103 2021','85041033033083',160000,'2007-01-22'),
(4,'Dr. Anita Naicker','Consultant Cardiologist','Cardiology','a.naicker@medirozahospital.com','+27 82 104 2028','85051043044084',132000,'2012-09-10'),
(5,'Dr. Ahmed Kara','Consultant Physician','Internal Medicine','a.kara@medirozahospital.com','+27 82 105 2035','85061053055085',128000,'2013-02-18'),
(6,'Dr. Yusuf Cassim','Senior Registrar','Emergency & Trauma','y.cassim@medirozahospital.com','+27 82 106 2042','85071063066086',74000,'2018-05-04'),
(7,'Michael Roberts','HR Director','Human Resources','m.roberts@medirozahospital.com','+27 82 107 2049','85081073077087',96000,'2010-11-15'),
(8,'Susan Pretorius','HR Officer','Human Resources','s.pretorius@medirozahospital.com','+27 82 108 2056','85091083088088',32000,'2016-08-23'),
(9,'Jameel Malik','IT Systems Administrator','IT','j.malik@medirozahospital.com','+27 82 109 2063','85101093099080',58000,'2015-04-12'),
(10,'Thabo Molefe','Network Engineer','IT','t.molefe@medirozahospital.com','+27 82 110 2070','85111103110081',46000,'2017-10-02'),
(11,'Nomvula Khumalo','Registered Nurse','Emergency & Trauma','n.khumalo@medirozahospital.com','+27 82 111 2077','85121113121082',34000,'2016-01-19'),
(12,'Lerato Mokoena','Registered Nurse','Pediatrics','l.mokoena@medirozahospital.com','+27 82 112 2084','85011123132083',33000,'2017-06-07'),
(13,'Bongani Ndlovu','Registered Nurse','Cardiology','b.ndlovu@medirozahospital.com','+27 82 113 2091','85021133143084',35000,'2015-12-01'),
(14,'Zanele Mahlangu','Nursing Sister','Theatre','z.mahlangu@medirozahospital.com','+27 82 114 2098','85031143154085',42000,'2013-03-25'),
(15,'Kagiso Sithole','Pharmacist','Pharmacy','k.sithole@medirozahospital.com','+27 82 115 2105','85041153165086',61000,'2014-09-08'),
(16,'Naledi Zulu','Pharmacy Assistant','Pharmacy','n.zulu@medirozahospital.com','+27 82 116 2112','85051163176087',26000,'2019-02-14'),
(17,'Themba Nkosi','Radiographer','Radiology','t.nkosi@medirozahospital.com','+27 82 117 2119','85061173187088',44000,'2016-07-30'),
(18,'Palesa Radebe','Radiographer','Radiology','p.radebe@medirozahospital.com','+27 82 118 2126','85071183198080',43000,'2017-04-11'),
(19,'Deepak Pillay','Lab Technologist','Diagnostics Lab','d.pillay@medirozahospital.com','+27 82 119 2133','85081193209081',41000,'2015-05-20'),
(20,'Kavitha Govender','Lab Technician','Diagnostics Lab','k.govender@medirozahospital.com','+27 82 120 2140','85091203220082',35000,'2018-08-06'),
(21,'Dr. Suresh Moodley','Consultant Radiologist','Radiology','s.moodley@medirozahospital.com','+27 82 121 2147','85101213231083',130000,'2012-02-28'),
(22,'Dr. Fatima Patel','Pediatrician','Pediatrics','f.patel@medirozahospital.com','+27 82 122 2154','85111223242084',118000,'2013-10-17'),
(23,'Nisha Singh','Physiotherapist','Rehabilitation','n.singh@medirozahospital.com','+27 82 123 2161','85121233253085',48000,'2016-11-09'),
(24,'Dr. Vikram Chetty','Anaesthetist','Theatre','v.chetty@medirozahospital.com','+27 82 124 2168','85011243264086',135000,'2011-06-13'),
(25,'David Smith','Facilities Manager','Operations','d.smith@medirozahospital.com','+27 82 125 2175','85021253275087',52000,'2014-01-27'),
(26,'Karen O''Connor','Billing Administrator','Finance','k.oconnor@medirozahospital.com','+27 82 126 2182','85031263286088',29000,'2018-03-19'),
(27,'James Wilson','Security Supervisor','Operations','j.wilson@medirozahospital.com','+27 82 127 2189','85041273297080',27000,'2019-09-02'),
(28,'Linda Fourie','Receptionist','Front Office','l.fourie@medirozahospital.com','+27 82 128 2196','85051283308081',19000,'2020-02-10'),
(29,'Peter van Wyk','Procurement Officer','Supply Chain','p.wyk@medirozahospital.com','+27 82 129 2203','85061293319082',38000,'2015-08-24'),
(30,'Andile Mbeki','Ward Clerk','Administration','a.mbeki@medirozahospital.com','+27 82 130 2210','85071303330083',21000,'2019-11-05');
UNLOCK TABLES;
```

**2. `shareholders` Table Dump (10 Corporate & Individual Shareholders):**
```sql
LOCK TABLES `shareholders` WRITE;
INSERT INTO `shareholders` `idshareholder_nameshare_percentshares_heldshare_class`) VALUES
(1,'Dr. Rajesh Naidoo',18.0,180000,'Ordinary'),
(2,'Cedar Health Holdings (Pty) Ltd',15.0,150000,'Ordinary'),
(3,'Dr. Johan van der Merwe',12.0,120000,'Ordinary'),
(4,'Reddy Family Trust',11.0,110000,'Ordinary'),
(5,'Thabo Molefe',10.0,100000,'Ordinary'),
(6,'Sarah Botha',9.0,90000,'Ordinary'),
(7,'Dr. Ahmed Kara',8.0,80000,'Preferential'),
(8,'Naledi Zulu',7.0,70000,'Ordinary'),
(9,'Michael Roberts',6.0,60000,'Ordinary'),
(10,'Dr. Vikram Chetty',4.0,40000,'Preferential');
UNLOCK TABLES;
```

#### Business & Security Impact
This is a serious privacy and regulatory issue (POPIA / GDPR / HIPAA equivalent). The dump exposes employee national ID numbers, work emails, phone numbers, salary details, and shareholder ownership information. The staff email addresses can also be used for targeted phishing or credential stuffing attacks against the `/staff/` portal.

#### Remediation
* Remove the `/old/` directory and any `.sql` backup files from the public web root immediately.
* Store database backups in encrypted storage that is not publicly accessible, with proper access controls.
* Do not rely on `robots.txt` to hide sensitive paths — it actually advertises those paths to attackers.

---

### [VULN-03] Weak PDF Encryption Passwords Allowing Offline Decryption of Confidential Patient Reports
* **Severity:** 🟠 **High**
* **Affected Files:** `patient_report_1.pdf`, `patient_report_2.pdf`, `patient_report_3.pdf` (downloaded from `/patient/portal.php`)

#### Description & Root Cause Analysis
After bypassing login on `/patient/portal.php`, I was able to download three password-protected pathology PDFs. The application claims the reports are protected and that the password is sent by the laboratory, but all three files used weak, easily guessable passwords. They were encrypted with legacy 128-bit PDF encryption (`$pdf$2*3*128`) and fell quickly to offline dictionary and keyboard-walk attacks using `pdf2john` and John the Ripper.

#### Extracted PDF Hashes & Cracked Credentials

1. `patient_report_1.pdf` — Cracked Password: `123456`
   ```text
   patient_report_1.pdf:$pdf$2*3*128*4294967292*1*32*3361663365326235643333353531613238303137316238333238373763353339*32*ef16c52ab8efce2c18c79e9d28895b5928bf4e5e4e758a4164004e56fffa0108*32*c431fab9cc5ef7b59c244b61b745f71ac5ba427b1b9102da468e77127f1e69d6
   ```
2. `patient_report_2.pdf` — Cracked Password: `password`
   ```text
   patient_report_2.pdf:$pdf$2*3*128*4294967292*1*32*3166346338373236356437626464363834663737303265633666363264616463*32*39f4e6b0aedf12344c340ffb39f8905528bf4e5e4e758a4164004e56fffa0108*32*408b37bcf12da873d7f2840f3c1b917a023961ded4c8164d38e46e9655e66775
   ```
3. `patient_report_3.pdf` — Cracked Password: `!@#$%^&`
   ```text
   patient_report_3.pdf:$pdf$2*3*128*4294967292*1*32*3261393066326130336634386337323631306164373264323130316137616538*32*5090fa0a5dba99cb97c9d140cd23119428bf4e5e4e758a4164004e56fffa0108*32*58e03d692cf37b50b0b5eaa189fcbd372260a949c8992ad7b44fd13e2b40c1f8
   ```

#### Decrypted Confidential Patient Reports (Proof of Concept)

| File | Patient Name | Patient ID | DOB | Lab Ref No | Referring Physician | Key Clinical Findings Exposed |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `patient_report_1.pdf` | **Sipho Dlamini** | `MG-P-10231` | `1984-06-12` | `LR-2024-1187` | Dr. Anita Naicker | Elevated White Cell Count (`11.8 x10^9/L` — HIGH) |
| `patient_report_2.pdf` | **Priya Reddy** | `MG-P-10244` | `1991-02-28` | `LR-2024-1192` | Dr. Johan van der Merwe | High Total Cholesterol (`6.4 mmol/L`), High LDL (`4.1 mmol/L`), High Triglycerides (`1.8 mmol/L`) |
| `patient_report_3.pdf` | **Emily Thompson** | `MG-P-10258` | `1978-09-03` | `LR-2024-1205` | Dr. Ahmed Kara | Low Haemoglobin (`11.4 g/dL`), Low Ferritin (`9 ug/L`), Low Vitamin D (`42 nmol/L`) |

#### Evidence (Decrypted Pathology Documents)

**Report 1 — Sipho Dlamini (`LR-2024-1187`):**

![Decrypted Patient Report 1](report1.png)

**Report 2 — Priya Reddy (`LR-2024-1192`):**

![Decrypted Patient Report 2](report2.png)

**Report 3 — Emily Thompson (`LR-2024-1205`):**

![Decrypted Patient Report 3](report3.png)

#### Remediation
* Use strong, unique, high-entropy passwords (at least 12–16 random characters) when encrypting patient PDFs.
* Move from the old 128-bit encryption (`$pdf$2*3*128`) to AES-256.
* Add proper per-user authorization checks on `/patient/portal.php` so one logged-in session cannot access or download reports belonging to other patients.

---

### [VULN-04] Insecure Transport Protocol (HTTP Without TLS) on Cardiac Patient Subdomain
* **Severity:** 🟡 **Medium**
* **Affected URL:** `http://heartpatient.medirozahospital.com/login.php`

#### Description & Proof of Concept
DNS and subdomain enumeration turned up an active cardiac patient login portal at `http://heartpatient.medirozahospital.com/login.php`. The site is only available over plain HTTP — there is no HTTPS.

#### Business & Security Impact
Login credentials and session cookies are sent in cleartext. Anyone on the same network (especially public Wi-Fi) can intercept them and perform man-in-the-middle or session hijacking attacks against cardiac patients.

#### Remediation
* Install and force a valid TLS certificate on all subdomains under `*.medirozahospital.com`.
* Set up a permanent 301 redirect from HTTP to HTTPS and enable HSTS.

---

## 4. 🔄 Ongoing Assessment & Next Steps
Testing on `medirozahospital.com` is still in progress. Next steps include:
* Checking the `/staff/` portal (found in robots.txt) for SQL injection, weak authentication, and credential reuse using the data pulled from the `/old/` SQL dump.
* Looking for IDOR and privilege escalation issues across both the patient and staff portals.

---

## 👤 Researcher Information
**Suryansh Gupta**  
Cybersecurity Intern (Batch B084) 

GitHub: [suryanshsec07](https://github.com/suryanshsec07)

LinkedIn: [suryanshsec07](https://www.linkedin.com/in/suryanshsec07)

## 📌 Project Metadata
**Program:** Cybersecurity & Ethical Hacking Internship at Networkwalks | **Week:** 04 | **Target:** `medirozahospital.com` (Authorized VDP Lab)
```
