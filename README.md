# PNP Asset Reporting System

## Overview

This is a Django 4.2 web application for managing PNP IT asset reports. It provides:

- **Admin interface** for monitoring reports, managing field users, and reviewing submissions.
- **Field user interface** for creating, editing, and submitting detailed asset reports.
- **Online status tracking** and role-based access control for admin vs field users.

The app uses SQLite by default and is preconfigured for the `Asia/Manila` timezone.

## 1. Environment Setup

1. **Clone or copy the project** into your machine.
2. Open a terminal in the project root (where `manage.py` lives).
3. (Recommended) Create and activate a virtual environment:

   ```bash
   python -m venv .venv
   .venv\Scripts\activate  # On Windows
   ```

4. Install Python dependencies:

   ```bash
   pip install -r requirements.txt
   ```

## 2. Database Migrations

From the project root (same folder as `manage.py`), run:

```bash
python manage.py migrate
```

This will create the SQLite database (`db.sqlite3`) and apply all migrations for the `core` and `assets` apps, as well as Django’s built-in apps.

## 3. Seeding Initial Data

The project includes a management command to create an admin account, several field users, and sample `AssetReport` data.

Run:

```bash
python manage.py seed_data
```

This will:

- Create an **admin user**:
  - **Username**: `admin`
  - **Password**: `admin123`
- Create **5 field users**:
  - `user1` – `user5` with password `user123`
- Insert several sample `AssetReport` records assigned to these field users.

If the users or reports already exist, the command will skip recreating them and print a message.

## 4. Running the Development Server

Start the Django development server with:

```bash
python manage.py runserver
```

By default, this serves the app at `http://127.0.0.1:8000/`.

## 5. Login & Roles

### Login URL

Open your browser and go to:

- `http://127.0.0.1:8000/login/`

### Default Credentials

- **Admin account**:
  - Username: `admin`
  - Password: `admin123`
- **Field user accounts**:
  - Username: `user1` – `user5`
  - Password: `user123`

### Role Behavior

- **Admin (`admin`)**:
  - Redirected to the **Admin Dashboard** on login.
  - Can view overall report statistics, see online/offline field users, and manage user accounts.
  - Can search, filter, view, and review all asset reports.
- **Field Users (`user1`–`user5`)**:
  - Redirected to the **User Dashboard** on login.
  - Can create new asset reports, save drafts, submit reports, and review their own history.

Self-registration is disabled; only admins can create field user accounts.

## 6. Project Structure (High-Level)

- `core/`
  - Custom `User` model, authentication views, admin dashboard, user management, and online tracking middleware.
- `assets/`
  - `AssetReport` model, forms, and views for field users and admin report review.
- `templates/`
  - `base.html` layout plus app-specific templates in `core/templates/core/` and `assets/templates/assets/`.
- `static/css/styles.css`
  - Dark, military-inspired Bootstrap 5 theme customizations.

## 7. Next Steps

- Adjust styling, logo, and wording to match your unit’s branding.
- Configure a production-ready database (e.g., PostgreSQL) and environment variables before deployment.
- Review and harden authentication and access controls for a production environment.

