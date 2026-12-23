# Project files


## Project root

- `.gitignore`: Files git must not upload
- `FILES.md`: This list
- `README.md`: Project documentation

## backend/app

- `__init__.py`: Package marker

## backend/app/analyzer

- `__init__.py`: Package marker
- `access_key_analyzer.py`: Access key checks
- `analyzer_engine.py`: Runs the analyzers
- `attack_path_analyzer.py`: Finds privilege escalation paths
- `exploit_validator.py`: Confirms paths with policy simulation
- `finding_manager.py`: Builds and manages findings
- `mitre_mapping.py`: Maps findings to MITRE ATT&CK
- `policy_analyzer.py`: Policy checks
- `risk_engine.py`: Risk scoring
- `role_analyzer.py`: Role checks
- `user_analyzer.py`: IAM user checks

## backend/app/api

- `__init__.py`: Package marker

## backend/app/api/routes

- `__init__.py`: Package marker
- `auth.py`: Register, login, logout
- `connection.py`: AWS connection test
- `findings.py`: Findings list and status
- `reports.py`: Report downloads
- `scan.py`: Scans and attack paths

## backend/app/auth

- `__init__.py`: Package marker
- `audit_log.py`: Writes login events to logs/login_events.txt
- `crypto.py`: Password hashing and tokens
- `service.py`: Login, lockout and sessions

## backend/app/collector

- `__init__.py`: Package marker
- `aws_connection.py`: Connects to and verifies AWS
- `iam_access_keys.py`: Collects access keys
- `iam_collector.py`: Runs all collectors
- `iam_groups.py`: Collects groups
- `iam_policies.py`: Collects policies
- `iam_roles.py`: Collects roles
- `iam_users.py`: Collects IAM users

## backend/app/core

- `__init__.py`: Package marker
- `security.py`: API key check

## backend/app/database

- `__init__.py`: Package marker
- `auth_db.py`: SQLite database for accounts
- `base.py`: Shared model base
- `connection.py`: In-memory scan database

## backend/app

- `main.py`: FastAPI app, local-only protection, routers

## backend/app/models

- `__init__.py`: Package marker
- `auth.py`: User, session and lockout tables
- `finding.py`: Finding table
- `scan.py`: Scan table with owner

## backend/app/repositories

- `scan_repository.py`: Saves and reads each user's scans

## backend/app/schemas

- `__init__.py`: Package marker
- `auth.py`: Register and login request rules
- `connection.py`: AWS credential request
- `database.py`: Database response shapes
- `finding.py`: Finding shape
- `risk.py`: Risk shape
- `scan.py`: Scan request

## backend/app/services

- `__init__.py`: Package marker
- `report_service.py`: JSON, CSV and HTML reports
- `scan_store.py`: In-memory scan store

## backend/app/utils

- `__init__.py`: Package marker
- `aws_helpers.py`: AWS helper functions
- `severity.py`: Severity levels

## backend

- `requirements.txt`: Backend Python packages
- `test_analyzer.py`: Analyzer script test
- `test_complete_analysis.py`: Full analysis test
- `test_database.py`: Database test
- `test_iam_collection.py`: IAM collection script
- `test_risk_engine.py`: Risk engine test
- `test_security.py`: Local access security tests

## backend/tests

- `test_attack_path_analyzer.py`: Attack path tests
- `test_auth.py`: Account and login log tests
- `test_policy_analyzer.py`: Policy tests
- `test_report_service.py`: Report tests
- `test_scan_isolation.py`: Users cannot see each other's scans

## frontend

- `index.html`: Page shell
- `package-lock.json`: Locked package versions
- `package.json`: Frontend packages

## frontend/public

- `favicon.svg`: Image asset
- `icons.svg`: Image asset

## frontend/src

- `App.jsx`: App layout and page switching

## frontend/src/assets

- `hero.png`: Image asset
- `react.svg`: Image asset
- `vite.svg`: Image asset

## frontend/src/auth

- `AuthContext.jsx`: Sign-in state

## frontend/src/components

- `AWSConnectionForm.jsx`: AWS credential form
- `AttackPaths.jsx`: Attack path view
- `FindingDetails.jsx`: One finding's details
- `FindingsTable.jsx`: Findings table
- `ReportDownload.jsx`: Report buttons
- `RiskCard.jsx`: Risk score card
- `ScanHistory.jsx`: Past scans
- `Sidebar.jsx`: Side menu
- `StatCard.jsx`: Number card
- `Topbar.jsx`: Header and sign out

## frontend/src

- `index.css`: All styles
- `main.jsx`: React entry point

## frontend/src/pages

- `Dashboard.jsx`: Main dashboard
- `LoginPage.jsx`: Sign in and create account

## frontend/src/services

- `api.js`: Backend API calls

## frontend

- `start-frontend.ps1`: Windows frontend start

## Project root

- `requirements.txt`: Root Python package list
- `start.py`: One-command start for backend and frontend

