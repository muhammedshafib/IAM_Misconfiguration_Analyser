# AWS IAM Misconfiguration Analyzer

An automated security assessment tool that identifies common AWS Identity and Access Management (IAM) misconfigurations through a web-based dashboard, and chains those misconfigurations into attacker-style privilege-escalation paths.

The application connects to an AWS account using user-provided AWS credentials, collects IAM configuration information, analyzes potential security risks, displays findings, and generates downloadable security reports.

## Attack Path Analysis (Red-Team View)

On top of the flat list of misconfigurations, the analyzer builds an **attack graph** over the collected IAM data and searches it for chains that reach Administrator-equivalent access — the same question a red teamer or an attacker asks: *"starting from this low-privilege identity, what is the shortest route to full control of the account?"*

Example of a path it can surface:

```
user/bob --[sts:AssumeRole]--> role/deployer
role/deployer --[iam:PassRole + launch Lambda]--> role/lambda-exec-admin
role/lambda-exec-admin --[already Allow:*/Resource:*]--> ADMIN
```

Each finding is also tagged with the corresponding **MITRE ATT&CK for Cloud** technique (e.g. `T1548.005` — Abuse Elevation Control Mechanism) so the report reads like a threat-informed assessment, not just a checklist.

**This stays entirely read-only.** The path-finding step (`backend/app/analyzer/attack_path_analyzer.py`) makes no AWS calls at all — it is pure graph analysis over data the normal scan already collected. An optional second step (`backend/app/analyzer/exploit_validator.py`) can *confirm* a path is real using AWS's own `iam:SimulatePrincipalPolicy` API, which answers "would this be allowed?" without ever performing the action, assuming a role, or creating a credential. Nothing in this project executes an escalation, creates a backdoor, or modifies any AWS resource — it finds and proves the existence of a problem, it does not exploit it.

New endpoints:

| Method | Endpoint | What it returns |
|---|---|---|
| GET | `/api/scan/{scan_id}/attack-paths` | The attack paths computed at scan time (no new AWS calls) |
| POST | `/api/scan/{scan_id}/attack-paths/validate` | Confirms each path with a live, non-destructive policy simulation (requires `iam:SimulatePrincipalPolicy` only) |

A new **Attack Paths** tab in the dashboard visualizes these chains, and the downloadable HTML report includes an "Attack Path Analysis (Red-Team View)" section.

## Accounts and Login Events

The dashboard and every analysis API require sign-in.

- **Sign up:** every person creates their own account from the login page. Nobody adds users for others, and there is no admin role.
- **Login events:** sign-ups, logins, failed logins, logouts and lockouts are written to `logs/login_events.txt` (git-ignored). No page or API shows them.
- **Privacy:** each account sees only its own scans, findings and reports.
- **Protection:** passwords hashed with scrypt; signed tokens (HS256); logout revokes the session; 5 failed attempts lock a username for 15 minutes.
- **Limit:** anyone with access to the project folder can read the log and database. Sign-up is open, so keep the app on localhost.

| Method | Endpoint | Access |
|---|---|---|
| POST | `/api/auth/register` | Public |
| POST | `/api/auth/login` | Public |
| POST | `/api/auth/logout` | Signed in |
| GET | `/api/auth/me` | Signed in |

Optional environment variables (`backend/.env`): `IAM_JWT_SECRET` (signing key; auto-generated into `backend/data/.jwt_secret` if unset) and `IAM_TOKEN_TTL_SECONDS` (session length, default 28800 = 8 hours).

Run the login tests with `cd backend && pytest tests/test_auth.py`.

## 1. Project Features

### AWS Account Connection

- Enter AWS Access Key ID.
- Enter AWS Secret Access Key.
- Select AWS Region.
- Optionally enter an AWS Session Token.
- Test AWS connection before starting a scan.
- Verify AWS identity using AWS STS.

### IAM Security Analysis

The analyzer checks for common IAM security issues, including:

- Over-privileged IAM users and roles.
- Administrator access.
- Wildcard permissions (`*`).
- Unrestricted `iam:PassRole` permissions.
- Risky IAM role trust policies.
- Direct user policy attachments.
- Inline IAM policies.
- Missing MFA configuration.
- Inactive IAM users.
- Old access keys.
- Other supported IAM policy and configuration risks.

*The checks available depend on the analyzer implementation and the permissions of the AWS scanning identity.*

### Security Reports

Download scan reports in:

- CSV format.
- JSON format.
- HTML format.

### Dashboard

- View scan results.
- View security findings.
- Review risk levels and risk scores.
- View scan history.
- Download reports.

## 2. Technologies Used

| Component           | Technology                       |
| ------------------- | -------------------------------- |
| Backend             | Python                           |
| Backend Framework   | FastAPI                          |
| AWS Integration     | Boto3                            |
| Frontend            | React                            |
| Frontend Build Tool | Vite                             |
| Database            | SQLite (in-memory configuration) |
| Testing             | Pytest                           |
| Version Control     | Git and GitHub                   |

## 3. System Requirements

Install the following software before starting:

1. Python 3.10 or a compatible version supported by the project dependencies.
2. Node.js and npm.
3. An AWS account for performing actual IAM scans.

Check the installations:

```powershell
python --version
node --version
npm --version
```

## 4. Download the Project from GitHub

Open PowerShell or terminal.

Clone the repository:

```powershell
git clone https://github.com/muhammedshafib/AWS-IAM-Misconfiguration-Analyzer.git
```

Move into the project folder:

```powershell
cd AWS-IAM-Misconfiguration-Analyzer
```

## 5.Windows Installation :-

Method 1 :-

Open PowerShell :-&#x20;

```powershell
python start.py
```

Method 2 :-

Move into the backend folder:

```powershell
cd backend
```

Create a Python virtual environment:

```powershell
python -m venv venv
```

Activate the virtual environment:

```powershell
.\venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, run this command for the current terminal session:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Activate again:

```powershell
.\venv\Scripts\Activate.ps1
```

Install the backend dependencies:

```powershell
pip install -r requirements.txt
```

### Backend Server :

Make sure you are inside the `backend` folder and the virtual environment is activated.

Run:

```powershell
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

If successful, the backend server will be available at:

**Backend:**

[http://127.0.0.1:8000](http://127.0.0.1:8000)

**API documentation:**

[http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)

**Health check:**

[http://127.0.0.1:8000/health](http://127.0.0.1:8000/health)

Keep this terminal running.

### Frontend Server :

Open a second terminal

Move into the frontend folder:

```powershell
cd frontend
```

Start the frontend development server:

```powershell
.\start-frontend.ps1
```

Open the application in your browser:

[http://localhost:5173](http://localhost:5173)

Keep the frontend terminal running.



## 6. Linux Installation :-

Method 1 :-

Open Terminal :-&#x20;

```powershell
python start.py
```

Method 2 :-

Move into the backend folder:

```powershell
cd backend
```

Create a Python virtual environment:

```powershell
python -m venv venv
```

Activate the virtual environment:

```powershell
source venv/bin/Activate
```

Install the backend dependencies:

```powershell
pip install -r requirements.txt
```

### Backend Server :

Make sure you are inside the `backend` folder and the virtual environment is activated.

Run:

```powershell
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

If successful, the backend server will be available at:

**Backend:**

[http://127.0.0.1:8000](http://127.0.0.1:8000)

**API documentation:**

[http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)

**Health check:**

[http://127.0.0.1:8000/health](http://127.0.0.1:8000/health)

Keep this terminal running.

### Frontend Server :

Open a second terminal

Move into the frontend folder:

```powershell
cd frontend
```

Here frontend start with npm :-

```powershell
npm install
```

Check frontend directory is ok :

```powershell
npm run build
```

To start :-

```powershell
npm run dev
```

Open the application in your browser:

[http://localhost:5173](http://localhost:5173)



## 7. Connect Your AWS Account

After opening the application:

1. Navigate to the AWS connection or scan page.
2. Enter your AWS Access Key ID.
3. Enter your AWS Secret Access Key.
4. Select your AWS Region.
5. Enter a Session Token if you are using temporary AWS credentials.
6. Click **Test AWS Connection**.
7. Wait for the connection verification result.
8. If the connection succeeds, click **Start IAM Scan**.

### Important AWS Credential Security

- Never use AWS root account access keys.
- Create a dedicated IAM scanning identity.
- Give that identity only the read permissions needed for the implemented checks.
- Never share your AWS Secret Access Key.
- Never commit AWS credentials to GitHub.
- Do not save real credentials in source code, `.env` files, Git commits, or screenshots.
- Use temporary AWS credentials with a session token when possible.

The application sends credentials to its local backend to create a Boto3 session. The described implementation does not intentionally save those credentials in the database. Run it locally and do not expose the backend publicly.

## 8. Run an IAM Security Scan

After a successful AWS connection:

1. Open the scan page.
2. Enter your AWS credentials.
3. Test the connection.
4. Start the IAM scan.
5. Wait for the collection and analysis process.
6. Review the dashboard results.
7. Open the findings section.
8. Review each finding and its recommended remediation.

The scanner uses AWS IAM information collected through Boto3 and analyzes the collected configuration for supported security issues.

## 9. Download Security Reports

After a scan has completed, open the report download section.

Choose the required report format:

| Report | Purpose                                                 |
| ------ | ------------------------------------------------------- |
| CSV    | Review findings in spreadsheet applications             |
| JSON   | Use structured scan results for further processing      |
| HTML   | View a readable security assessment report in a browser |

The reports contain information from the completed scan, including supported finding details and risk information.

## 10. Run Backend Tests

Open another terminal.

Move into the backend folder:

```powershell
cd backend
```

Activate the virtual environment:

```powershell
.\venv\Scripts\Activate.ps1
```

Run the tests:

```powershell
pytest -v
```

The tests check supported backend functionality, security behavior, risk analysis, and report generation.

## 11. Common Problems and Solutions

### Problem 1: Python is not recognized

Check:

```powershell
python --version
```

Install Python and ensure it is available in your system PATH.

### Problem 2: Virtual environment activation is blocked

Run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Then:

```powershell
.\venv\Scripts\Activate.ps1
```

### Problem 3: Backend dependency errors

Run inside the backend folder:

```powershell
pip install -r requirements.txt
```

### Problem 4: Frontend cannot connect to backend

Check that:

- The backend is running on port 8000.
- The frontend is running on port 5173.
- The backend health endpoint works.
- The frontend API base URL points to `http://127.0.0.1:8000`.

### Problem 6: AWS connection fails

Check:

- Access Key ID is correct.
- Secret Access Key is correct.
- Region is correct.
- Session Token is valid when using temporary credentials.
- The AWS identity has the required IAM read permissions.
- The AWS credentials have not expired.

### Problem 7: No scan findings appear

Check whether the scan completed successfully, whether the AWS identity has permission to collect the required IAM information, and whether the configured analyzer checks apply to the account.

## 12. Database Information

The current project uses an in-memory SQLite database.

Important limitations:

- Database tables are initialized when the backend starts.
- Scan history is stored in memory.
- Scan history and findings are lost when the backend process stops.
- Restarting the backend creates a fresh in-memory database.

A persistent database can be introduced in a future version.

## 13. Project Folder Structure

```text
AWS-IAM-Misconfiguration-Analyzer/
│
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── api/
│   │   ├── analyzer/
│   │   ├── collector/
│   │   ├── core/
│   │   ├── database/
│   │   ├── models/
│   │   ├── repositories/
│   │   ├── schemas/
|   |   ├── services/
│   │   └── utils/
│   │
│   ├── tests/
|   |   ├── test_policy_analyzer.py
│   │   └── test_report_service.py
|   ├── .env.example
|   ├── requirements.txt
|   ├── test_analyzer.py
|   ├── test_complete_analysis.py
|   ├── test_database.py
|   ├── test_iam_collection.py
|   ├── test_risk_engine.py
│   └── test_security.py
│
├── frontend/
│   ├── public/
│   ├── src/
│   │   ├── assets/
│   │   ├── components/
│   │   ├── pages/
│   │   ├── services/
│   │   ├── App.jsx
│   │   ├── index.css
│   │   └── main.jsx
│   ├── package.json
│   ├── package-lock.json
│   ├── start-frontend.ps1
│   └── index.html
│
├── .gitignore
├── requirements.txt
├── start.py
└── README.md
```

## 14. Security Notice

This project is intended for local development and security assessment.

The backend is configured for local access and should not be exposed directly to the public internet.

Before deploying this application in a production environment, implement proper user authentication, authorization, HTTPS, secure secret handling, and appropriate AWS credential management.

Always perform AWS scans only on accounts and resources you are authorized to assess.

## 15. GitHub Repository

Source code:

[https://github.com/muhammedshafib/AWS-IAM-Misconfiguration-Analyzer](https://github.com/muhammedshafib/AWS-IAM-Misconfiguration-Analyzer)

## 16. Project Objective

The objective of the AWS IAM Misconfiguration Analyzer is to help security analysts identify common AWS IAM security weaknesses, understand their associated risks, and generate reports that support security review and remediation.

**Developed as an AWS Cloud Security and IAM Security Assessment Project.**
